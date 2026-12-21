# -*- coding: utf-8 -*-
"""Strict mTLS client certificate, trust bundle, and CSR validation.

Revocation-checking policy:
- When ``birth_crl_file`` or ``operational_crl_file`` is configured, all PEM CRLs
  in that file are loaded into the corresponding X.509 trust store.
- Leaf certificate revocation checking (``X509StoreFlags.CRL_CHECK``) is enforced
  against the configured CRLs. Verification fails closed if a required CRL for
  the leaf's issuing CA is missing, expired, or unverifiable.
"""
import base64
import binascii
import os
import re
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, padding, rsa
from cryptography.x509.oid import ExtensionOID, ExtendedKeyUsageOID, NameOID
from OpenSSL import crypto
from OpenSSL._util import lib as _ossl_lib
from tlslite.errors import (
    TLSAuthenticationTypeError,
    TLSNoAuthenticationError,
    TLSValidationError,
)

_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s+.*?\s+-----END CERTIFICATE-----",
    re.DOTALL,
)
_PEM_CRL_RE = re.compile(
    r"-----BEGIN X509 CRL-----\s+.*?\s+-----END X509 CRL-----",
    re.DOTALL,
)


def _cert_sha256_openssl(cert):
    """Return lowercase hex SHA-256 fingerprint of an OpenSSL X509 object."""
    return cert.digest("sha256").decode("ascii").replace(":", "").lower()


def _cert_sha256_crypto(cert):
    """Return lowercase hex SHA-256 fingerprint of a cryptography Certificate."""
    return cert.fingerprint(hashes.SHA256()).hex().lower()


def _set_ssl_client_purpose(store):
    """Apply OpenSSL sslclient purpose (X509_PURPOSE_SSL_CLIENT) to an X509Store."""
    res = _ossl_lib.X509_STORE_set_purpose(store._store, _ossl_lib.X509_PURPOSE_SSL_CLIENT)
    if res != 1:
        raise RuntimeError("Failed to configure OpenSSL X509_PURPOSE_SSL_CLIENT on trust store.")


def _check_ca_eku_purpose(ca_crypto):
    """Return error string if a CA certificate restricts EKU and excludes clientAuth."""
    try:
        eku = ca_crypto.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        if (
            ExtendedKeyUsageOID.CLIENT_AUTH not in eku
            and ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE not in eku
        ):
            return "CA certificate ExtendedKeyUsage does not permit id-kp-clientAuth."
    except x509.ExtensionNotFound:
        pass
    return None


def _verify_self_signed_root(cert_ossl, cert_crypto, bundle_path, idx):
    """Cryptographically verify a self-signed Root CA and its validity period."""
    pub = cert_crypto.public_key()
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(
                cert_crypto.signature,
                cert_crypto.tbs_certificate_bytes,
                padding.PKCS1v15(),
                cert_crypto.signature_hash_algorithm,
            )
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(
                cert_crypto.signature,
                cert_crypto.tbs_certificate_bytes,
                ec.ECDSA(cert_crypto.signature_hash_algorithm),
            )
        elif isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            pub.verify(cert_crypto.signature, cert_crypto.tbs_certificate_bytes)
        else:
            raise ValueError("Unsupported Root CA public key type.")
    except InvalidSignature as err:
        raise ValueError(
            "Root CA certificate #{0} in trust bundle {1} has an invalid self-signature.".format(
                idx + 1, bundle_path
            )
        ) from err

    store = crypto.X509Store()
    store.add_cert(cert_ossl)
    try:
        crypto.X509StoreContext(store, cert_ossl).verify_certificate()
    except crypto.X509StoreContextError as err:
        raise ValueError(
            "Root CA certificate #{0} in trust bundle {1} failed verification: {2}".format(
                idx + 1, bundle_path, err
            )
        ) from err


class TrustBundle:
    """Validated CA trust bundle separating root anchors from authorized issuing CAs."""

    def __init__(self, path, roots, intermediates, issuing_ca_fps, root_fps, crls=None):
        self.path = path
        self.roots = roots
        self.intermediates = intermediates
        self.issuing_ca_fps = issuing_ca_fps
        self.root_fps = root_fps
        self.crls = crls or []

    @classmethod
    def from_pem_file(cls, path, crl_path=None, logger=None):
        """Load and validate a PEM CA trust bundle (and optional CRL bundle) from disk."""
        if not path or not isinstance(path, str):
            raise ValueError("Trust bundle path is not configured.")
        if not os.path.isfile(path):
            raise ValueError("Trust bundle file does not exist: {0}".format(path))

        with open(path, "r", encoding="utf-8") as fso:
            pem_data = fso.read()

        if not pem_data or not pem_data.strip():
            raise ValueError("Trust bundle file is empty: {0}".format(path))

        pem_blocks = _PEM_CERT_RE.findall(pem_data)
        if not pem_blocks:
            raise ValueError("Trust bundle contains no PEM certificates: {0}".format(path))

        roots = []
        intermediates = []
        intermediate_meta = []
        issuing_ca_fps = set()
        root_fps = set()

        for idx, block in enumerate(pem_blocks):
            try:
                cert_crypto = x509.load_pem_x509_certificate(block.encode("utf-8"))
                cert_ossl = crypto.load_certificate(crypto.FILETYPE_PEM, block.encode("utf-8"))
            except Exception as err:
                raise ValueError(
                    "Malformed certificate #{0} in trust bundle {1}: {2}".format(idx + 1, path, err)
                ) from err

            is_self_issued = cert_crypto.subject == cert_crypto.issuer

            try:
                bc = cert_crypto.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
                has_bc = True
                is_ca = bc.ca
            except x509.ExtensionNotFound:
                has_bc = False
                is_ca = False

            if has_bc and not is_ca:
                raise ValueError(
                    "Certificate #{0} in trust bundle {1} has BasicConstraints CA:FALSE and cannot be used as a CA.".format(
                        idx + 1, path
                    )
                )

            if not has_bc:
                # Only explicitly configured legacy X.509v1 self-signed Root CAs may omit BasicConstraints.
                if not (cert_crypto.version == x509.Version.v1 and is_self_issued):
                    raise ValueError(
                        "Certificate #{0} in trust bundle {1} lacks BasicConstraints CA:TRUE.".format(
                            idx + 1, path
                        )
                    )

            try:
                ku = cert_crypto.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
                if not ku.key_cert_sign:
                    raise ValueError(
                        "CA certificate #{0} in trust bundle {1} lacks keyCertSign KeyUsage.".format(
                            idx + 1, path
                        )
                    )
            except x509.ExtensionNotFound:
                pass

            ca_eku_err = _check_ca_eku_purpose(cert_crypto)
            if ca_eku_err:
                raise ValueError(
                    "CA certificate #{0} in trust bundle {1} is unsuitable for TLS client authentication: {2}".format(
                        idx + 1, path, ca_eku_err
                    )
                )

            fp = _cert_sha256_crypto(cert_crypto)

            if is_self_issued:
                _verify_self_signed_root(cert_ossl, cert_crypto, path, idx)
                roots.append(cert_ossl)
                root_fps.add(fp)
            else:
                intermediates.append(cert_ossl)
                intermediate_meta.append((idx, cert_ossl, cert_crypto))
                issuing_ca_fps.add(fp)

        if not roots:
            raise ValueError(
                "Trust bundle {0} must contain at least one valid Root CA certificate.".format(path)
            )
        if not intermediates:
            raise ValueError(
                "Trust bundle {0} must contain at least one authorized Issuing CA certificate.".format(path)
            )

        # Verify every configured intermediate CA chains to an approved Root CA in this bundle
        root_store = crypto.X509Store()
        for root_cert in roots:
            root_store.add_cert(root_cert)

        for idx, int_ossl, int_crypto in intermediate_meta:
            other_intermediates = [c for c in intermediates if c is not int_ossl]
            try:
                ctx = crypto.X509StoreContext(root_store, int_ossl, chain=other_intermediates)
                ctx.verify_certificate()
            except crypto.X509StoreContextError as err:
                raise ValueError(
                    "Intermediate CA #{0} ({1}) in trust bundle {2} failed chain validation: {3}".format(
                        idx + 1, int_crypto.subject.rfc4514_string(), path, err
                    )
                ) from err

        crls = []
        if crl_path:
            if not isinstance(crl_path, str) or not os.path.isfile(crl_path):
                raise ValueError("CRL file does not exist: {0}".format(crl_path))
            with open(crl_path, "r", encoding="utf-8") as fso:
                crl_data = fso.read()
            if not crl_data or not crl_data.strip():
                raise ValueError("CRL file is empty: {0}".format(crl_path))
            crl_blocks = _PEM_CRL_RE.findall(crl_data)
            if not crl_blocks:
                raise ValueError("CRL file contains no PEM CRLs: {0}".format(crl_path))
            for idx, block in enumerate(crl_blocks):
                try:
                    crls.append(crypto.load_crl(crypto.FILETYPE_PEM, block.encode("utf-8")))
                except Exception as err:
                    raise ValueError(
                        "Malformed CRL #{0} in {1}: {2}".format(idx + 1, crl_path, err)
                    ) from err

        if logger:
            logger.info(
                "Loaded trust bundle %s (%d root(s), %d issuing CA(s), %d CRL(s))",
                path,
                len(roots),
                len(intermediates),
                len(crls),
            )

        return cls(
            path=path,
            roots=roots,
            intermediates=intermediates,
            issuing_ca_fps=issuing_ca_fps,
            root_fps=root_fps,
            crls=crls,
        )


def _check_leaf_constraints(leaf_crypto):
    """Validate BasicConstraints, KeyUsage, and ExtendedKeyUsage for TLS client auth."""
    try:
        bc = leaf_crypto.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        if bc.ca:
            return "Client certificate must not be a CA certificate."
    except x509.ExtensionNotFound:
        pass

    try:
        ku = leaf_crypto.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        if not ku.digital_signature:
            return "Client certificate KeyUsage does not permit digitalSignature."
    except x509.ExtensionNotFound:
        pass

    try:
        eku = leaf_crypto.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            return "Client certificate ExtendedKeyUsage does not include id-kp-clientAuth."
    except x509.ExtensionNotFound:
        return "Client certificate is missing ExtendedKeyUsage (id-kp-clientAuth required)."

    return None


def _check_intermediate_chain_purpose(verified_chain):
    """Verify intermediate CAs in the verified chain permit TLS client authentication."""
    for ca_ossl in verified_chain[1:-1]:
        err = _check_ca_eku_purpose(ca_ossl.to_cryptography())
        if err:
            return err
    return None


def verify_client_cert_chain(x509_chain, trust_bundle, logger=None):
    """Verify a tlslite X509CertChain against a TrustBundle.

    Returns (True, None) on success, or (False, reason) on failure.
    """
    if not x509_chain or not getattr(x509_chain, "x509List", None):
        return (False, "No client certificate presented.")

    if not trust_bundle:
        return (False, "Trust bundle is not configured.")

    client_ossl = []
    for raw_cert in x509_chain.x509List:
        try:
            der_bytes = bytes(raw_cert.bytes)
            client_ossl.append(crypto.load_certificate(crypto.FILETYPE_ASN1, der_bytes))
        except Exception as err:
            return (False, "Invalid client certificate encoding: {0}".format(err))

    leaf_ossl = client_ossl[0]
    leaf_crypto = leaf_ossl.to_cryptography()

    constraint_err = _check_leaf_constraints(leaf_crypto)
    if constraint_err:
        return (False, constraint_err)

    store = crypto.X509Store()
    _set_ssl_client_purpose(store)
    for root_cert in trust_bundle.roots:
        store.add_cert(root_cert)

    if trust_bundle.crls:
        for crl in trust_bundle.crls:
            store.add_crl(crl)
        store.set_flags(crypto.X509StoreFlags.CRL_CHECK)

    untrusted_intermediates = client_ossl[1:] + list(trust_bundle.intermediates)
    store_ctx = crypto.X509StoreContext(store, leaf_ossl, chain=untrusted_intermediates)

    try:
        store_ctx.verify_certificate()
        verified_chain = store_ctx.get_verified_chain()
    except crypto.X509StoreContextError as err:
        return (False, "Certificate chain verification failed: {0}".format(err))

    # Require at least [leaf, issuing_ca, root_ca] so direct root-signed leaves are rejected
    if not verified_chain or len(verified_chain) < 3:
        return (False, "Client certificate must be issued by an authorized Issuing CA (not directly by a Root CA).")

    chain_purpose_err = _check_intermediate_chain_purpose(verified_chain)
    if chain_purpose_err:
        return (False, chain_purpose_err)

    issuing_fp = _cert_sha256_openssl(verified_chain[1])
    if issuing_fp not in trust_bundle.issuing_ca_fps:
        return (False, "Issuing CA is not in the approved Issuing CA list.")

    root_fp = _cert_sha256_openssl(verified_chain[-1])
    if root_fp not in trust_bundle.root_fps:
        return (False, "Root CA is not an approved trust anchor.")

    if logger:
        logger.debug(
            "Client certificate verified against %s (subject=%s, issuer_fp=%s)",
            trust_bundle.path,
            leaf_crypto.subject.rfc4514_string(),
            issuing_fp[:16],
        )
    return (True, None)


class StrictMTLSChecker:
    """tlslite handshake checker enforcing strict mTLS against Birth or Operational CAs."""

    def __init__(self, birth_trust, operational_trust, logger=None):
        self.birth_trust = birth_trust
        self.operational_trust = operational_trust
        self.logger = logger
        self.checkResumedSession = True

    def __call__(self, connection):
        if getattr(connection, "resumed", False):
            if self.logger:
                self.logger.warning("Strict mTLS rejected resumed TLS session.")
            raise TLSValidationError("TLS session resumption is disabled in strict mTLS mode.")

        if getattr(connection.session, "srpUsername", None):
            if self.logger:
                self.logger.warning("Strict mTLS rejected SRP authentication attempt.")
            raise TLSAuthenticationTypeError("SRP authentication is disabled in strict mTLS mode.")

        chain = getattr(connection.session, "clientCertChain", None)
        if not chain or not getattr(chain, "x509List", None):
            if self.logger:
                self.logger.warning("Strict mTLS rejected connection without client certificate.")
            raise TLSNoAuthenticationError("Client certificate is required.")

        birth_ok, birth_err = verify_client_cert_chain(chain, self.birth_trust, logger=self.logger)
        if birth_ok:
            connection._mtls_cert_role = "birth"
            return

        op_ok, op_err = verify_client_cert_chain(chain, self.operational_trust, logger=self.logger)
        if op_ok:
            connection._mtls_cert_role = "operational"
            return

        if self.logger:
            self.logger.warning(
                "Strict mTLS client certificate rejected (birth=%s; operational=%s)",
                birth_err,
                op_err,
            )
        raise TLSValidationError("Client certificate failed strict mTLS trust validation.")


def _load_csr(csr_data):
    """Parse a CSR submitted as PEM, base64-encoded DER (EST standard), or raw DER."""
    if not csr_data:
        raise ValueError("Empty CSR.")

    if isinstance(csr_data, str):
        raw_bytes = csr_data.encode("utf-8")
    else:
        raw_bytes = bytes(csr_data)

    stripped = raw_bytes.strip()
    if stripped.startswith(b"-----BEGIN"):
        return x509.load_pem_x509_csr(stripped)

    compact = re.sub(rb"\s+", b"", stripped)
    try:
        der_bytes = base64.b64decode(compact, validate=True)
        return x509.load_der_x509_csr(der_bytes)
    except (binascii.Error, ValueError):
        pass

    return x509.load_der_x509_csr(raw_bytes)


def _extract_common_names(name):
    """Return list of CommonName values from an x509.Name."""
    return [attr.value for attr in name.get_attributes_for_oid(NameOID.COMMON_NAME)]


def _extract_san_set(extensions):
    """Return a set of (type, value) tuples for SubjectAlternativeName entries."""
    try:
        san_ext = extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        return {(type(entry).__name__, str(entry.value)) for entry in san_ext}
    except x509.ExtensionNotFound:
        return set()


def validate_csr_and_identity(csr_data, client_cert_chain, logger=None):
    """Verify CSR signature and bind requested identity to the authenticated client certificate.

    Returns (True, None) on success, or (False, reason) on failure.
    """
    if not client_cert_chain or not getattr(client_cert_chain, "x509List", None):
        return (False, "Authenticated client certificate is missing.")

    try:
        csr = _load_csr(csr_data)
    except Exception as err:
        if logger:
            logger.warning("CSR parsing failed: %s", err)
        return (False, "Malformed CSR.")

    if not csr.is_signature_valid:
        if logger:
            logger.warning("CSR signature validation failed.")
        return (False, "Invalid CSR signature.")

    try:
        leaf_der = bytes(client_cert_chain.x509List[0].bytes)
        leaf_cert = x509.load_der_x509_certificate(leaf_der)
    except Exception as err:
        return (False, "Invalid authenticated client certificate: {0}".format(err))

    cert_cns = _extract_common_names(leaf_cert.subject)
    csr_cns = _extract_common_names(csr.subject)

    if not cert_cns:
        return (False, "Authenticated client certificate has no CommonName identity.")
    if not csr_cns:
        return (False, "CSR has no CommonName identity.")
    if cert_cns != csr_cns:
        if logger:
            logger.warning(
                "CSR CommonName %s does not match authenticated client certificate CommonName %s",
                csr_cns,
                cert_cns,
            )
        return (False, "CSR device identity does not match authenticated client certificate.")

    csr_sans = _extract_san_set(csr.extensions)
    if csr_sans:
        cert_sans = _extract_san_set(leaf_cert.extensions)
        if not csr_sans.issubset(cert_sans):
            if logger:
                logger.warning("CSR SubjectAlternativeName entries exceed authenticated client certificate SANs.")
            return (False, "CSR SubjectAlternativeName does not match authenticated client certificate.")

    return (True, None)
