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
from datetime import datetime, timedelta, timezone
import os
import re
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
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
_ALLOWED_CSR_EXTENSION_OIDS = frozenset({ExtensionOID.SUBJECT_ALTERNATIVE_NAME})
_ALLOWED_CSR_EXTENSION_SHORT_NAMES = frozenset({"subjectAltName"})
DEFAULT_CA_EXPIRY_WARNING_DAYS = 30
DEFAULT_MAX_CA_PATH_DEPTH = 16
DEFAULT_MAX_CA_PATH_STEPS = 256
DEFAULT_MAX_CA_PATH_ATTEMPTS = 64


class _CAPathBudgetExceededError(ValueError):
    """Raised when alternate CA path exploration exceeds the configured budget."""


def _utc_now():
    """Return the current UTC datetime (timezone-aware)."""
    return datetime.now(timezone.utc)


def _cert_not_before_utc(cert_crypto):
    """Return timezone-aware UTC notBefore datetime for a cryptography Certificate."""
    dt = cert_crypto.not_valid_before
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _cert_not_after_utc(cert_crypto):
    """Return timezone-aware UTC notAfter datetime for a cryptography Certificate."""
    dt = cert_crypto.not_valid_after
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _extract_strict_pem_certs(pem_data, source_label):
    """Extract PEM certificate blocks and reject unexpected/malformed data outside cert blocks."""
    if not pem_data or not pem_data.strip():
        raise ValueError("{0} is empty.".format(source_label))
    blocks = _PEM_CERT_RE.findall(pem_data)
    if not blocks:
        raise ValueError("{0} contains no PEM certificates.".format(source_label))
    remainder_lines = [
        line.strip()
        for line in _PEM_CERT_RE.sub("", pem_data).splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if remainder_lines:
        raise ValueError(
            "{0} contains unexpected or malformed PEM/non-certificate data.".format(source_label)
        )
    return blocks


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


def _check_leaf_issuance_pathlen(verified_chain):
    """Ensure every CA in verified_chain permits issuing an end-entity leaf below verified_chain[0]."""
    for idx, chain_cert in enumerate(verified_chain):
        chain_crypto = chain_cert.to_cryptography()
        try:
            bc = chain_crypto.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
            if bc.ca and bc.path_length is not None and bc.path_length < idx:
                raise ValueError(
                    "CA '{0}' in operational signing hierarchy violates pathLenConstraint={1} for device certificate issuance (depth={2}).".format(
                        chain_crypto.subject.rfc4514_string(), bc.path_length, idx
                    )
                )
        except x509.ExtensionNotFound:
            pass


def _ca_allows_depth(cert_ossl, required_sub_cas):
    """Return True if cert_ossl's BasicConstraints pathLenConstraint allows required_sub_cas below it."""
    try:
        bc = cert_ossl.to_cryptography().extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        if bc.ca and bc.path_length is not None and bc.path_length < required_sub_cas:
            return False
    except x509.ExtensionNotFound:
        pass
    return True


def _ca_is_time_valid(cert_ossl, now_utc):
    """Return True if cert_ossl is within its validity interval at now_utc."""
    cert_crypto = cert_ossl.to_cryptography()
    return _cert_not_before_utc(cert_crypto) <= now_utc < _cert_not_after_utc(cert_crypto)


def _iter_candidate_ca_paths(
    start_cert,
    intermediates,
    roots,
    max_depth=DEFAULT_MAX_CA_PATH_DEPTH,
    max_steps=DEFAULT_MAX_CA_PATH_STEPS,
    verify_time=None,
    for_leaf_issuance=False,
    allowed_first_fps=None,
):
    """Yield cycle-safe, pruned (candidate_intermediates, root_cert) pairs within a bounded step budget."""
    now_utc = verify_time or _utc_now()
    ints_by_subj = {}
    ints_by_issuer = {}
    seen_int_fps = set()
    for cert in intermediates or ():
        fp = _cert_sha256_openssl(cert)
        if fp in seen_int_fps or not _ca_is_time_valid(cert, now_utc):
            continue
        seen_int_fps.add(fp)
        subj_der = cert.get_subject().der()
        iss_der = cert.get_issuer().der()
        ints_by_subj.setdefault(subj_der, []).append((cert, fp))
        ints_by_issuer.setdefault(iss_der, set()).add(subj_der)

    roots_by_subj = {}
    seen_root_fps = set()
    for root in roots or ():
        fp = _cert_sha256_openssl(root)
        if fp in seen_root_fps or not _ca_is_time_valid(root, now_utc):
            continue
        seen_root_fps.add(fp)
        roots_by_subj.setdefault(root.get_subject().der(), []).append(root)

    # Reverse reachability from roots to prune dead-end intermediate subjects early
    reachable_subjs = set(roots_by_subj.keys())
    queue = list(reachable_subjs)
    while queue:
        curr_subj = queue.pop()
        for child_subj in ints_by_issuer.get(curr_subj, ()):
            if child_subj not in reachable_subjs:
                reachable_subjs.add(child_subj)
                queue.append(child_subj)

    start_fp = _cert_sha256_openssl(start_cert)
    depth_offset = 1 if for_leaf_issuance else 0
    steps = [0]

    def _walk(curr_cert, path_ints, visited_fps):
        issuer_der = curr_cert.get_issuer().der()
        if issuer_der not in reachable_subjs:
            return
        req_sub_cas = len(path_ints) + depth_offset
        if allowed_first_fps is None or len(path_ints) >= 1:
            for root_cand in roots_by_subj.get(issuer_der, ()):
                steps[0] += 1
                if steps[0] > max_steps:
                    raise _CAPathBudgetExceededError(
                        "CA path exploration exceeded maximum traversal budget ({0} steps).".format(max_steps)
                    )
                if _ca_allows_depth(root_cand, req_sub_cas):
                    yield (path_ints, root_cand)
        if len(path_ints) >= max_depth:
            return
        for next_int, next_fp in ints_by_subj.get(issuer_der, ()):
            steps[0] += 1
            if steps[0] > max_steps:
                raise _CAPathBudgetExceededError(
                    "CA path exploration exceeded maximum traversal budget ({0} steps).".format(max_steps)
                )
            if next_fp in visited_fps:
                continue
            if allowed_first_fps is not None and not path_ints and next_fp not in allowed_first_fps:
                continue
            if not _ca_allows_depth(next_int, req_sub_cas):
                continue
            yield from _walk(next_int, path_ints + [next_int], visited_fps | {next_fp})

    yield from _walk(start_cert, [], {start_fp})


def _verify_ca_against_roots(
    ca_ossl,
    roots,
    other_intermediates,
    verify_time=None,
    for_leaf_issuance=False,
    logger=None,
    max_steps=DEFAULT_MAX_CA_PATH_STEPS,
    max_attempts=DEFAULT_MAX_CA_PATH_ATTEMPTS,
):
    """Verify an intermediate/signing CA chains to at least one approved Root CA and return the chain."""
    other_list = list(other_intermediates or [])
    last_err = None

    # Fast path: combined root store and full intermediate list
    try:
        fast_store = _build_x509_store(roots, ssl_client_purpose=False, verify_time=verify_time)
        ctx = crypto.X509StoreContext(fast_store, ca_ossl, chain=other_list)
        ctx.verify_certificate()
        verified_chain = ctx.get_verified_chain()
        if for_leaf_issuance:
            _check_leaf_issuance_pathlen(verified_chain)
        return verified_chain
    except (crypto.X509StoreContextError, ValueError) as err:
        last_err = err

    # Bounded multi-level alternate path fallback across pruned intermediate/root combinations
    attempts = 0
    try:
        for cand_ints, cand_root in _iter_candidate_ca_paths(
            ca_ossl,
            other_list,
            roots,
            max_steps=max_steps,
            verify_time=verify_time,
            for_leaf_issuance=for_leaf_issuance,
        ):
            attempts += 1
            if attempts > max_attempts:
                raise _CAPathBudgetExceededError(
                    "CA path exploration exceeded maximum verification attempts ({0}).".format(max_attempts)
                )
            try:
                r_store = _build_x509_store([cand_root], ssl_client_purpose=False, verify_time=verify_time)
                ctx = crypto.X509StoreContext(r_store, ca_ossl, chain=cand_ints)
                ctx.verify_certificate()
                verified_chain = ctx.get_verified_chain()
                if for_leaf_issuance:
                    _check_leaf_issuance_pathlen(verified_chain)
                return verified_chain
            except (crypto.X509StoreContextError, ValueError) as err:
                if last_err is None:
                    last_err = err
    except _CAPathBudgetExceededError as budget_err:
        if logger:
            logger.warning("CA path selection aborted: %s", budget_err)
        raise budget_err

    raise last_err


def _check_ca_cert_constraints(cert_crypto, label, allow_v1_root=False):
    """Validate BasicConstraints, KeyUsage, and EKU for a CA certificate."""
    is_self_issued = cert_crypto.subject == cert_crypto.issuer

    try:
        bc = cert_crypto.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        has_bc = True
        is_ca = bc.ca
    except x509.ExtensionNotFound:
        has_bc = False
        is_ca = False

    if has_bc and not is_ca:
        raise ValueError("{0} has BasicConstraints CA:FALSE and cannot be used as a CA.".format(label))

    if not has_bc:
        if not (allow_v1_root and cert_crypto.version == x509.Version.v1 and is_self_issued):
            raise ValueError("{0} lacks BasicConstraints CA:TRUE.".format(label))

    try:
        ku = cert_crypto.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        if not ku.key_cert_sign:
            raise ValueError("{0} lacks keyCertSign KeyUsage.".format(label))
    except x509.ExtensionNotFound:
        pass

    ca_eku_err = _check_ca_eku_purpose(cert_crypto)
    if ca_eku_err:
        raise ValueError("{0} is unsuitable for TLS client authentication: {1}".format(label, ca_eku_err))


def _verify_self_signed_root(cert_ossl, cert_crypto, bundle_path, idx, verify_time=None):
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
    store.set_time(verify_time or _utc_now())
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

        pem_blocks = _extract_strict_pem_certs(pem_data, "Trust bundle {0}".format(path))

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

        # Verify every configured intermediate CA chains to at least one approved Root CA in this bundle
        for idx, int_ossl, int_crypto in intermediate_meta:
            other_intermediates = [c for c in intermediates if c is not int_ossl]
            try:
                _verify_ca_against_roots(int_ossl, roots, other_intermediates)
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


def _build_x509_store(roots, crls=None, ssl_client_purpose=True, verify_time=None):
    """Build an OpenSSL X509Store with optional sslclient purpose, CRLs, and verification time."""
    store = crypto.X509Store()
    store.set_time(verify_time or _utc_now())
    if ssl_client_purpose:
        _set_ssl_client_purpose(store)
    for root_cert in roots:
        store.add_cert(root_cert)
    if crls:
        for crl in crls:
            store.add_crl(crl)
        store.set_flags(crypto.X509StoreFlags.CRL_CHECK)
    return store


def _verify_candidate_chain(store, leaf_ossl, candidate_intermediates, trust_bundle):
    """Attempt full X.509 verification with a candidate intermediate list."""
    store_ctx = crypto.X509StoreContext(store, leaf_ossl, chain=candidate_intermediates)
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

    return (True, issuing_fp)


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

    client_intermediates = client_ossl[1:]
    bundle_intermediates = list(trust_bundle.intermediates)

    # Fast path: combined root store with bundle-first intermediates
    fast_store = _build_x509_store(trust_bundle.roots, trust_bundle.crls)
    ok, detail = _verify_candidate_chain(
        fast_store, leaf_ossl, bundle_intermediates + client_intermediates, trust_bundle
    )
    if ok:
        if logger:
            logger.debug(
                "Client certificate verified against %s (subject=%s, issuer_fp=%s)",
                trust_bundle.path,
                leaf_crypto.subject.rfc4514_string(),
                detail[:16],
            )
        return (True, None)

    primary_err = detail
    # Bounded multi-level alternate path fallback across pruned intermediate/root combinations
    all_intermediates = bundle_intermediates + client_intermediates
    attempts = 0
    try:
        for cand_ints, cand_root in _iter_candidate_ca_paths(
            leaf_ossl,
            all_intermediates,
            trust_bundle.roots,
            allowed_first_fps=trust_bundle.issuing_ca_fps,
        ):
            attempts += 1
            if attempts > DEFAULT_MAX_CA_PATH_ATTEMPTS:
                raise _CAPathBudgetExceededError(
                    "Client certificate path exploration exceeded maximum verification attempts ({0}).".format(
                        DEFAULT_MAX_CA_PATH_ATTEMPTS
                    )
                )
            store = _build_x509_store([cand_root], trust_bundle.crls)
            ok, detail = _verify_candidate_chain(store, leaf_ossl, cand_ints, trust_bundle)
            if ok:
                if logger:
                    logger.debug(
                        "Client certificate verified against %s (subject=%s, issuer_fp=%s)",
                        trust_bundle.path,
                        leaf_crypto.subject.rfc4514_string(),
                        detail[:16],
                    )
                return (True, None)
            if primary_err is None:
                primary_err = detail
    except _CAPathBudgetExceededError as budget_err:
        if logger:
            logger.warning("Client certificate path selection aborted: %s", budget_err)
        return (False, str(budget_err))

    return (False, primary_err or "Certificate chain verification failed.")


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
            return

        op_ok, op_err = verify_client_cert_chain(chain, self.operational_trust, logger=self.logger)
        if op_ok:
            return

        if self.logger:
            self.logger.warning(
                "Strict mTLS client certificate rejected (birth=%s; operational=%s)",
                birth_err,
                op_err,
            )
        raise TLSValidationError("Client certificate failed strict mTLS trust validation.")


def validate_signing_ca_objects(
    ca_ossl,
    ca_key_ossl,
    operational_trust,
    signing_ca_label="issuing_ca_cert",
    logger=None,
    warning_days=DEFAULT_CA_EXPIRY_WARNING_DAYS,
    verify_time=None,
    cacerts_pem=None,
):
    """Validate loaded signing CA certificate and private key objects against operational_trust.

    When ``cacerts_pem`` is provided, also requires a complete authorized path within
    that validated ``/cacerts`` response bundle and caps lifetime against it.
    Returns a dict with ``verified_chain``, ``earliest_not_after``, ``now_utc``,
    ``fingerprint``, ``ca_ossl``, and ``ca_key_ossl``.
    """
    if operational_trust is None:
        raise ValueError("Operational trust bundle is not configured.")
    if ca_ossl is None:
        raise ValueError("Operational signing CA ({0}) could not be loaded.".format(signing_ca_label))
    if ca_key_ossl is None:
        raise ValueError("Operational signing private key for {0} could not be loaded.".format(signing_ca_label))

    ca_crypto = ca_ossl.to_cryptography()
    _check_ca_cert_constraints(
        ca_crypto,
        "Operational signing CA {0}".format(signing_ca_label),
        allow_v1_root=False,
    )

    fp = _cert_sha256_crypto(ca_crypto)
    if ca_crypto.subject == ca_crypto.issuer or fp in operational_trust.root_fps:
        raise ValueError(
            "Operational signing CA {0} cannot be a Root CA; an authorized Operational Issuing CA is required.".format(
                signing_ca_label
            )
        )

    if fp not in operational_trust.issuing_ca_fps:
        raise ValueError(
            "Operational signing CA {0} is not in the authorized Operational Issuing CA trust bundle.".format(
                signing_ca_label
            )
        )

    now_utc = verify_time or _utc_now()
    if cacerts_pem is not None:
        cacerts_blocks = _extract_strict_pem_certs(cacerts_pem, "/cacerts response bundle")
        roots_for_verify = []
        ints_for_verify = []
        for blk in cacerts_blocks:
            c_ossl = crypto.load_certificate(crypto.FILETYPE_PEM, blk.encode("utf-8"))
            c_crypto = c_ossl.to_cryptography()
            c_fp = _cert_sha256_crypto(c_crypto)
            if c_crypto.subject == c_crypto.issuer:
                if c_fp in operational_trust.root_fps:
                    roots_for_verify.append(c_ossl)
            elif c_fp != fp and c_fp in operational_trust.issuing_ca_fps:
                ints_for_verify.append(c_ossl)
        if not roots_for_verify:
            raise ValueError("/cacerts response bundle contains no approved Operational Root CA.")
    else:
        roots_for_verify = operational_trust.roots
        ints_for_verify = [c for c in operational_trust.intermediates if _cert_sha256_openssl(c) != fp]

    try:
        verified_chain = _verify_ca_against_roots(
            ca_ossl, roots_for_verify, ints_for_verify, verify_time=now_utc, for_leaf_issuance=True, logger=logger
        )
    except (crypto.X509StoreContextError, ValueError) as err:
        raise ValueError(
            "Operational signing CA {0} failed chain validation against operational_trust_file: {1}".format(
                signing_ca_label, err
            )
        ) from err

    if not verified_chain or len(verified_chain) < 2:
        raise ValueError(
            "Operational signing CA {0} did not resolve to an approved Operational Root CA.".format(signing_ca_label)
        )

    # Verify private key matches signing CA certificate
    ca_key_crypto = ca_key_ossl.to_cryptography_key()
    key_spki = ca_key_crypto.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    cert_spki = ca_crypto.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if key_spki != cert_spki:
        raise ValueError(
            "Operational signing private key does not match operational signing certificate {0}.".format(
                signing_ca_label
            )
        )

    earliest_not_after = None
    warn_delta = timedelta(days=warning_days) if warning_days is not None and warning_days > 0 else None
    for chain_cert in verified_chain:
        chain_crypto = chain_cert.to_cryptography()
        not_before = _cert_not_before_utc(chain_crypto)
        not_after = _cert_not_after_utc(chain_crypto)
        if now_utc < not_before or now_utc >= not_after:
            raise ValueError(
                "Certificate '{0}' in operational signing hierarchy has no positive remaining validity at {1}.".format(
                    chain_crypto.subject.rfc4514_string(), now_utc.isoformat()
                )
            )
        if warn_delta is not None and (not_after - now_utc) <= warn_delta and logger:
            logger.warning(
                "Operational signing hierarchy CA '%s' expires soon on %s (within %d days).",
                chain_crypto.subject.rfc4514_string(),
                not_after.isoformat(),
                warning_days,
            )
        if earliest_not_after is None or not_after < earliest_not_after:
            earliest_not_after = not_after

    return {
        "verified_chain": verified_chain,
        "earliest_not_after": earliest_not_after,
        "now_utc": now_utc,
        "fingerprint": fp,
        "ca_ossl": ca_ossl,
        "ca_key_ossl": ca_key_ossl,
    }


def validate_operational_signing_ca(
    signing_ca_path,
    operational_trust,
    signing_key_path=None,
    signing_key_passphrase=None,
    logger=None,
    warning_days=DEFAULT_CA_EXPIRY_WARNING_DAYS,
):
    """Validate that issuing_ca_cert and issuing_ca_key are valid and authorized by operational_trust."""
    if not signing_ca_path or not isinstance(signing_ca_path, str):
        raise ValueError("Operational signing CA (issuing_ca_cert) is not configured.")
    if not os.path.isfile(signing_ca_path):
        raise ValueError("Operational signing CA file does not exist: {0}".format(signing_ca_path))

    with open(signing_ca_path, "r", encoding="utf-8") as fso:
        pem_data = fso.read()

    pem_blocks = _extract_strict_pem_certs(pem_data, "Operational signing CA {0}".format(signing_ca_path))
    if len(pem_blocks) != 1:
        raise ValueError(
            "Operational signing CA file {0} must contain exactly one PEM certificate.".format(signing_ca_path)
        )

    try:
        ca_ossl = crypto.load_certificate(crypto.FILETYPE_PEM, pem_blocks[0].encode("utf-8"))
    except Exception as err:
        raise ValueError("Malformed operational signing CA {0}: {1}".format(signing_ca_path, err)) from err

    if not signing_key_path or not isinstance(signing_key_path, str):
        raise ValueError("Operational signing private key (issuing_ca_key) is not configured.")
    if not os.path.isfile(signing_key_path):
        raise ValueError("Operational signing private key file does not exist: {0}".format(signing_key_path))

    try:
        with open(signing_key_path, "rb") as fso:
            key_bytes = fso.read()
    except OSError as err:
        raise ValueError(
            "Operational signing private key file {0} could not be read: {1}".format(signing_key_path, err)
        ) from err

    if not key_bytes or not key_bytes.strip():
        raise ValueError("Operational signing private key file is empty: {0}".format(signing_key_path))

    password = signing_key_passphrase.encode("utf-8") if signing_key_passphrase is not None else None
    try:
        private_key = serialization.load_pem_private_key(key_bytes, password=password)
    except (TypeError, ValueError) as err:
        raise ValueError(
            "Failed to load operational signing private key {0} (malformed key or invalid passphrase).".format(
                signing_key_path
            )
        ) from err

    ca_key_ossl = crypto.PKey.from_cryptography_key(private_key)
    info = validate_signing_ca_objects(
        ca_ossl,
        ca_key_ossl,
        operational_trust,
        signing_ca_label=signing_ca_path,
        logger=logger,
        warning_days=warning_days,
    )

    if logger:
        logger.info(
            "Validated operational signing CA %s and matching private key (fp=%s)",
            signing_ca_path,
            info["fingerprint"][:16],
        )
    return info


def validate_cacerts_bundle(
    signing_ca_path,
    chain_file_list,
    operational_trust,
    logger=None,
    verify_time=None,
    signing_ca_ossl=None,
):
    """Validate issuing_ca_cert (or pre-loaded signing_ca_ossl) and ca_cert_chain_list for /cacerts.

    Returns the validated, deduplicated PEM certificate bundle string.
    """
    if operational_trust is None:
        raise ValueError("Operational trust bundle is not configured.")
    if not chain_file_list or not isinstance(chain_file_list, (list, tuple)):
        raise ValueError("Strict mTLS requires non-empty ca_cert_chain_list for /cacerts.")

    if signing_ca_ossl is not None:
        signing_ossl = signing_ca_ossl
        signing_crypto = signing_ossl.to_cryptography()
        signing_pem_block = crypto.dump_certificate(crypto.FILETYPE_PEM, signing_ossl).decode("utf-8").strip()
        signing_label = signing_ca_path or signing_crypto.subject.rfc4514_string()
    else:
        if not signing_ca_path or not isinstance(signing_ca_path, str) or not os.path.isfile(signing_ca_path):
            raise ValueError("Operational signing CA file does not exist: {0}".format(signing_ca_path))
        with open(signing_ca_path, "r", encoding="utf-8") as fso:
            signing_pem = fso.read()
        signing_blocks = _extract_strict_pem_certs(signing_pem, "Operational signing CA {0}".format(signing_ca_path))
        if len(signing_blocks) != 1:
            raise ValueError(
                "Operational signing CA file {0} must contain exactly one PEM certificate.".format(signing_ca_path)
            )
        try:
            signing_ossl = crypto.load_certificate(crypto.FILETYPE_PEM, signing_blocks[0].encode("utf-8"))
            signing_crypto = signing_ossl.to_cryptography()
        except Exception as err:
            raise ValueError("Malformed operational signing CA {0}: {1}".format(signing_ca_path, err)) from err
        signing_pem_block = signing_blocks[0].strip()
        signing_label = signing_ca_path

    _check_ca_cert_constraints(signing_crypto, "Operational signing CA {0}".format(signing_label), allow_v1_root=False)
    signing_fp = _cert_sha256_crypto(signing_crypto)
    if signing_fp not in operational_trust.issuing_ca_fps:
        raise ValueError(
            "Operational signing CA {0} is not authorized in operational_trust_file.".format(signing_label)
        )

    bundle_roots = []
    bundle_intermediates = [signing_ossl]
    bundle_intermediate_meta = [(signing_label, signing_ossl, signing_crypto)]
    seen_fps = {signing_fp}
    ordered_pems = [signing_pem_block + "\n"]

    for chain_path in chain_file_list:
        if not chain_path or not isinstance(chain_path, str):
            raise ValueError("Invalid entry in ca_cert_chain_list: {0}".format(chain_path))
        if not os.path.isfile(chain_path):
            raise ValueError("Configured ca_cert_chain_list file does not exist: {0}".format(chain_path))
        try:
            with open(chain_path, "r", encoding="utf-8") as fso:
                pem_data = fso.read()
        except OSError as err:
            raise ValueError("Configured ca_cert_chain_list file {0} could not be read: {1}".format(chain_path, err)) from err
        blocks = _extract_strict_pem_certs(pem_data, "Configured ca_cert_chain_list file {0}".format(chain_path))

        for idx, block in enumerate(blocks):
            label = "Certificate #{0} in ca_cert_chain_list file {1}".format(idx + 1, chain_path)
            try:
                cert_ossl = crypto.load_certificate(crypto.FILETYPE_PEM, block.encode("utf-8"))
                cert_crypto = cert_ossl.to_cryptography()
            except Exception as err:
                raise ValueError("Malformed {0}: {1}".format(label, err)) from err

            _check_ca_cert_constraints(cert_crypto, label, allow_v1_root=True)
            fp = _cert_sha256_crypto(cert_crypto)
            is_self_issued = cert_crypto.subject == cert_crypto.issuer

            if is_self_issued:
                if fp not in operational_trust.root_fps:
                    raise ValueError("{0} is not an approved Root CA in operational_trust_file.".format(label))
                _verify_self_signed_root(cert_ossl, cert_crypto, chain_path, idx, verify_time=verify_time)
                if fp not in seen_fps:
                    bundle_roots.append(cert_ossl)
            else:
                if fp not in operational_trust.issuing_ca_fps:
                    raise ValueError("{0} is not an authorized Issuing CA in operational_trust_file.".format(label))
                if fp not in seen_fps:
                    bundle_intermediates.append(cert_ossl)
                    bundle_intermediate_meta.append((chain_path, cert_ossl, cert_crypto))

            if fp not in seen_fps:
                seen_fps.add(fp)
                ordered_pems.append(block.strip() + "\n")

    if not bundle_roots:
        raise ValueError(
            "/cacerts response bundle must include at least one approved Operational Root CA in ca_cert_chain_list."
        )

    now_utc = verify_time or _utc_now()
    for src_path, int_ossl, int_crypto in bundle_intermediate_meta:
        other_ints = [c for c in bundle_intermediates if c is not int_ossl]
        try:
            _verify_ca_against_roots(int_ossl, bundle_roots, other_ints, verify_time=now_utc)
        except crypto.X509StoreContextError as err:
            raise ValueError(
                "CA certificate '{0}' from {1} failed chain validation within /cacerts response bundle: {2}".format(
                    int_crypto.subject.rfc4514_string(), src_path, err
                )
            ) from err

    if logger:
        logger.info(
            "Validated /cacerts response bundle (%d root(s), %d issuing/intermediate CA(s))",
            len(bundle_roots),
            len(bundle_intermediates),
        )
    return "".join(ordered_pems)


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


def validate_csr_extensions(csr, logger=None):
    """Validate that a cryptography CSR contains only allowlisted extensions without duplicates."""
    try:
        extensions = csr.extensions
    except x509.DuplicateExtension as err:
        if logger:
            logger.warning("CSR rejected due to duplicate extension: %s", err)
        return (False, "CSR contains duplicate extensions.")

    for ext in extensions:
        if ext.oid not in _ALLOWED_CSR_EXTENSION_OIDS:
            ext_name = getattr(ext.oid, "_name", None) or ext.oid.dotted_string
            if logger:
                logger.warning("CSR rejected due to unauthorized extension: %s", ext_name)
            return (False, "Unauthorized CSR extension: {0}".format(ext_name))

    return (True, None)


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

    ext_ok, ext_err = validate_csr_extensions(csr, logger=logger)
    if not ext_ok:
        return (False, ext_err)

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
