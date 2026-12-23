#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Tests for strict mTLS client certificate validation, endpoint authorization, CSR binding, and E2E OpenSSL CA."""
import base64
import datetime
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

import OpenSSL.crypto as ossl_crypto
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from tlslite.api import HandshakeSettings, TLSConnection, VerifierDB, parsePEMKey
from tlslite.errors import TLSAuthenticationTypeError, TLSError, TLSNoAuthenticationError
from tlslite.x509 import X509 as TlsliteX509
from tlslite.x509certchain import X509CertChain

sys.path.insert(0, ".")
sys.path.insert(1, "..")

from est_proxy.est_handler import ESTSrvHandler
from est_proxy.mtls import TrustBundle, verify_client_cert_chain
from est_proxy.secureserver import SecureServer


def _gen_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _sign_cert(
    subject_cn,
    subject_key,
    issuer_name,
    issuer_key,
    not_before,
    not_after,
    is_ca=False,
    key_usage=None,
    eku=None,
    san=None,
    serial=None,
    include_bc=True,
):
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject_cn))
        .issuer_name(issuer_name)
        .public_key(subject_key.public_key())
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    if include_bc:
        builder = builder.add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    if is_ca and include_bc:
        builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()), critical=False)
    if key_usage is not None:
        builder = builder.add_extension(key_usage, critical=True)
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    if san is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def _build_v1_root_pem(cn, key, not_before_offset=-3600, not_after_offset=86400 * 365):
    """Build an X.509v1 self-signed Root CA (serial 0, no BasicConstraints) matching iPNX profile."""
    cert = ossl_crypto.X509()
    cert.set_version(0)
    cert.set_serial_number(0)
    cert.get_subject().CN = cn
    cert.set_issuer(cert.get_subject())
    cert.gmtime_adj_notBefore(not_before_offset)
    cert.gmtime_adj_notAfter(not_after_offset)
    pkey = ossl_crypto.PKey.from_cryptography_key(key)
    cert.set_pubkey(pkey)
    cert.sign(pkey, "sha256")
    return ossl_crypto.dump_certificate(ossl_crypto.FILETYPE_PEM, cert).decode("utf-8")


def _to_pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def _key_to_pem(key):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode("utf-8")


def _make_csr_b64(cn, key, san=None, corrupt_sig=False):
    builder = x509.CertificateSigningRequestBuilder().subject_name(_name(cn))
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    csr = builder.sign(key, hashes.SHA256())
    der = bytearray(csr.public_bytes(serialization.Encoding.DER))
    if corrupt_sig:
        der[-1] ^= 0xFF
    return base64.b64encode(bytes(der)).decode("ascii")


def _p7_b64_to_certs(b64_body):
    """Decode EST base64 PKCS#7 response into cryptography X509 certificates."""
    pem_p7 = "-----BEGIN PKCS7-----\n{0}\n-----END PKCS7-----\n".format(b64_body.strip())
    proc = subprocess.run(
        ["openssl", "pkcs7", "-inform", "PEM", "-print_certs"],
        input=pem_p7.encode("utf-8"),
        capture_output=True,
        check=True,
    )
    certs = []
    for block in proc.stdout.decode("utf-8").split("-----END CERTIFICATE-----"):
        if "-----BEGIN CERTIFICATE-----" in block:
            pem = block[block.index("-----BEGIN CERTIFICATE-----"):] + "-----END CERTIFICATE-----\n"
            certs.append(x509.load_pem_x509_certificate(pem.encode("utf-8")))
    return certs


class _StubCAHandler:
    """Minimal CA handler stub returning dummy PEM cert/chain for targeted HTTP/TLS tests."""

    def __init__(self, cfg_file=None, logger=None):
        self.cfg_file = cfg_file
        self.logger = logger

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def ca_certs_get(self):
        return self._dummy_ca_pem

    def enroll(self, _csr):
        return (None, self._dummy_leaf_pem, None)


class _StubESTHandler(ESTSrvHandler):
    def _config_load(self):
        self.openssl_bin = "openssl"
        self.cahandler = _StubCAHandler


class StrictMTLSTestCases(unittest.TestCase):
    """Comprehensive tests for strict mTLS enforcement, trust validation, and E2E OpenSSL CA."""

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        now = datetime.datetime.utcnow()
        past = now - datetime.timedelta(days=10)
        future = now + datetime.timedelta(days=365)

        cls.ca_ku = x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        )
        cls.leaf_ku = x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=True,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        )

        # EST Server CA & Server TLS cert (with SAN=IP:127.0.0.1 and DNS:localhost for hostname verification)
        cls.srv_ca_key = _gen_key()
        cls.srv_ca_cert = _sign_cert("EST Server Root CA", cls.srv_ca_key, _name("EST Server Root CA"), cls.srv_ca_key, past, future, is_ca=True, key_usage=cls.ca_ku)
        cls.srv_key = _gen_key()
        cls.srv_cert = _sign_cert(
            "localhost",
            cls.srv_key,
            cls.srv_ca_cert.subject,
            cls.srv_ca_key,
            past,
            future,
            is_ca=False,
            key_usage=cls.leaf_ku,
            eku=[ExtendedKeyUsageOID.SERVER_AUTH],
            san=[x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))],
        )

        # Birth CA hierarchy #1 (X.509v3)
        cls.birth_root1_key = _gen_key()
        cls.birth_root1 = _sign_cert("Birth Root CA 1", cls.birth_root1_key, _name("Birth Root CA 1"), cls.birth_root1_key, past, future, is_ca=True, key_usage=cls.ca_ku)
        cls.birth_int1_key = _gen_key()
        cls.birth_int1 = _sign_cert("Birth Issuing CA 1", cls.birth_int1_key, cls.birth_root1.subject, cls.birth_root1_key, past, future, is_ca=True, key_usage=cls.ca_ku)

        # Birth CA hierarchy #2 (migration)
        cls.birth_root2_key = _gen_key()
        cls.birth_root2 = _sign_cert("Birth Root CA 2", cls.birth_root2_key, _name("Birth Root CA 2"), cls.birth_root2_key, past, future, is_ca=True, key_usage=cls.ca_ku)
        cls.birth_int2_key = _gen_key()
        cls.birth_int2 = _sign_cert("Birth Issuing CA 2", cls.birth_int2_key, cls.birth_root2.subject, cls.birth_root2_key, past, future, is_ca=True, key_usage=cls.ca_ku)

        # Operational CA hierarchy #1: Legacy X.509v1 Root CA (no BasicConstraints) -> X.509v3 Issuing CA
        cls.op_v1_root_key = _gen_key()
        cls.op_v1_root_pem = _build_v1_root_pem("iPNX Operational Root CA", cls.op_v1_root_key)
        cls.op_v1_root = x509.load_pem_x509_certificate(cls.op_v1_root_pem.encode("utf-8"))
        cls.op_int1_key = _gen_key()
        cls.op_int1 = _sign_cert("Operational Issuing CA 1", cls.op_int1_key, cls.op_v1_root.subject, cls.op_v1_root_key, past, future, is_ca=True, key_usage=cls.ca_ku)

        # Operational CA hierarchy #2 (X.509v3 migration)
        cls.op_root2_key = _gen_key()
        cls.op_root2 = _sign_cert("Operational Root CA 2", cls.op_root2_key, _name("Operational Root CA 2"), cls.op_root2_key, past, future, is_ca=True, key_usage=cls.ca_ku)
        cls.op_int2_key = _gen_key()
        cls.op_int2 = _sign_cert("Operational Issuing CA 2", cls.op_int2_key, cls.op_root2.subject, cls.op_root2_key, past, future, is_ca=True, key_usage=cls.ca_ku)

        # Unauthorized intermediate under approved Birth Root CA 1 (not in birth-trust.pem)
        cls.unauth_int_key = _gen_key()
        cls.unauth_int = _sign_cert("Unauthorized Birth Intermediate", cls.unauth_int_key, cls.birth_root1.subject, cls.birth_root1_key, past, future, is_ca=True, key_usage=cls.ca_ku)

        # Unknown CA
        cls.unk_root_key = _gen_key()
        cls.unk_root = _sign_cert("Unknown Root CA", cls.unk_root_key, _name("Unknown Root CA"), cls.unk_root_key, past, future, is_ca=True, key_usage=cls.ca_ku)

        # Device keys and certs
        cls.dev_key = _gen_key()
        cls.dev_rekey = _gen_key()
        cls.birth_leaf1 = _sign_cert("AP-SERIAL-001", cls.dev_key, cls.birth_int1.subject, cls.birth_int1_key, past, future, key_usage=cls.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
        cls.birth_leaf2 = _sign_cert("AP-SERIAL-002", cls.dev_key, cls.birth_int2.subject, cls.birth_int2_key, past, future, key_usage=cls.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
        cls.op_leaf1 = _sign_cert("AP-SERIAL-001", cls.dev_key, cls.op_int1.subject, cls.op_int1_key, past, future, key_usage=cls.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
        cls.op_leaf2 = _sign_cert("AP-SERIAL-002", cls.dev_key, cls.op_int2.subject, cls.op_int2_key, past, future, key_usage=cls.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])

        # Edge/invalid device certs
        cls.direct_root_leaf = _sign_cert("AP-SERIAL-001", cls.dev_key, cls.birth_root1.subject, cls.birth_root1_key, past, future, key_usage=cls.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
        cls.unauth_int_leaf = _sign_cert("AP-SERIAL-001", cls.dev_key, cls.unauth_int.subject, cls.unauth_int_key, past, future, key_usage=cls.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
        cls.server_eku_leaf = _sign_cert("AP-SERIAL-001", cls.dev_key, cls.birth_int1.subject, cls.birth_int1_key, past, future, key_usage=cls.leaf_ku, eku=[ExtendedKeyUsageOID.SERVER_AUTH])
        cls.self_signed_leaf = _sign_cert("AP-SERIAL-001", cls.dev_key, _name("AP-SERIAL-001"), cls.dev_key, past, future, key_usage=cls.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
        cls.unknown_ca_leaf = _sign_cert("AP-SERIAL-001", cls.dev_key, cls.unk_root.subject, cls.unk_root_key, past, future, key_usage=cls.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
        cls.expired_leaf = _sign_cert("AP-SERIAL-001", cls.dev_key, cls.birth_int1.subject, cls.birth_int1_key, now - datetime.timedelta(days=30), now - datetime.timedelta(days=1), key_usage=cls.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
        cls.not_yet_valid_leaf = _sign_cert("AP-SERIAL-001", cls.dev_key, cls.birth_int1.subject, cls.birth_int1_key, now + datetime.timedelta(days=5), future, key_usage=cls.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
        cls.revoked_leaf = _sign_cert("AP-REVOKED-001", cls.dev_key, cls.birth_int1.subject, cls.birth_int1_key, past, future, key_usage=cls.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH], serial=99999)

        # Multi-CRL bundle (one CRL per Birth Issuing CA)
        cls.birth_crl1 = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(cls.birth_int1.subject)
            .last_update(past)
            .next_update(future)
            .add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(99999).revocation_date(past).build())
            .sign(cls.birth_int1_key, hashes.SHA256())
        )
        cls.birth_crl2 = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(cls.birth_int2.subject)
            .last_update(past)
            .next_update(future)
            .sign(cls.birth_int2_key, hashes.SHA256())
        )
        cls.expired_crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(cls.birth_int1.subject)
            .last_update(now - datetime.timedelta(days=30))
            .next_update(now - datetime.timedelta(days=1))
            .sign(cls.birth_int1_key, hashes.SHA256())
        )

        # Write files
        d = cls.tmpdir.name
        cls.srv_ca_path = os.path.join(d, "srv-ca.pem")
        cls.srv_key_path = os.path.join(d, "srv.key.pem")
        cls.srv_cert_path = os.path.join(d, "srv.crt.pem")
        cls.birth_trust_path = os.path.join(d, "birth-trust.pem")
        cls.op_trust_path = os.path.join(d, "operational-trust.pem")
        cls.birth_crl_path = os.path.join(d, "birth-crl.pem")
        cls.expired_crl_path = os.path.join(d, "expired-crl.pem")
        cls.op_int1_key_path = os.path.join(d, "op-int1.key.pem")
        cls.op_int1_cert_path = os.path.join(d, "op-int1.crt.pem")
        cls.op_int1_crl_path = os.path.join(d, "op-int1.crl.pem")
        cls.op_v1_root_path = os.path.join(d, "op-v1-root.crt.pem")
        cls.dev_key_path = os.path.join(d, "dev.key.pem")
        cls.rekey_path = os.path.join(d, "dev_rekey.key.pem")
        cls.cert_save_dir = os.path.join(d, "issued_certs")
        os.makedirs(cls.cert_save_dir, exist_ok=True)

        with open(cls.srv_ca_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(cls.srv_ca_cert))
        with open(cls.srv_key_path, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(cls.srv_key))
        with open(cls.srv_cert_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(cls.srv_cert) + _to_pem(cls.srv_ca_cert))
        with open(cls.birth_trust_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(cls.birth_root1) + _to_pem(cls.birth_int1) + _to_pem(cls.birth_root2) + _to_pem(cls.birth_int2))
        with open(cls.op_trust_path, "w", encoding="utf-8") as f:
            f.write(cls.op_v1_root_pem + _to_pem(cls.op_int1) + _to_pem(cls.op_root2) + _to_pem(cls.op_int2))
        with open(cls.birth_crl_path, "wb") as f:
            f.write(cls.birth_crl1.public_bytes(serialization.Encoding.PEM) + cls.birth_crl2.public_bytes(serialization.Encoding.PEM))
        with open(cls.expired_crl_path, "wb") as f:
            f.write(cls.expired_crl.public_bytes(serialization.Encoding.PEM))
        with open(cls.op_int1_key_path, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(cls.op_int1_key))
        with open(cls.op_int1_cert_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(cls.op_int1))
        op_crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(cls.op_int1.subject)
            .last_update(past)
            .next_update(future)
            .sign(cls.op_int1_key, hashes.SHA256())
        )
        with open(cls.op_int1_crl_path, "wb") as f:
            f.write(op_crl.public_bytes(serialization.Encoding.PEM))
        with open(cls.op_v1_root_path, "w", encoding="utf-8") as f:
            f.write(cls.op_v1_root_pem)
        with open(cls.dev_key_path, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(cls.dev_key))
        with open(cls.rekey_path, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(cls.dev_rekey))

        _StubCAHandler._dummy_ca_pem = _to_pem(cls.op_int1) + cls.op_v1_root_pem
        _StubCAHandler._dummy_leaf_pem = _to_pem(cls.op_leaf1)

    @classmethod
    def tearDownClass(cls):
        cls.tmpdir.cleanup()

    def _write_cfg(self, strict_mtls="true", birth_trust=None, op_trust=None, birth_crl=None, srp_db=None, with_openssl_ca=False, include_cahandler=True):
        cfg_path = os.path.join(self.tmpdir.name, "test_{0}.cfg".format(next(tempfile._get_candidate_names())))
        lines = [
            "[DEFAULT]",
            "debug = False",
            "connection_log = False",
            "[Daemon]",
            "address = 127.0.0.1",
            "port = 0",
            "key_file = {0}".format(self.srv_key_path),
            "cert_file = {0}".format(self.srv_cert_path),
        ]
        if strict_mtls is not None:
            lines.append("strict_mtls = {0}".format(strict_mtls))
        if birth_trust is not None:
            lines.append("birth_trust_file = {0}".format(birth_trust))
        if op_trust is not None:
            lines.append("operational_trust_file = {0}".format(op_trust))
        if birth_crl is not None:
            lines.append("birth_crl_file = {0}".format(birth_crl))
        if srp_db is not None:
            lines.extend(["[SRP]", "userdb = {0}".format(srp_db)])
        if with_openssl_ca or (include_cahandler and str(strict_mtls).lower() != "false" and birth_trust is not None and op_trust is not None):
            lines.extend([
                "[CAhandler]",
                "handler_file = examples.ca_handler.openssl_ca_handler",
                "issuing_ca_key = {0}".format(self.op_int1_key_path),
                "issuing_ca_cert = {0}".format(self.op_int1_cert_path),
                "issuing_ca_crl = {0}".format(self.op_int1_crl_path),
                "ca_cert_chain_list = [\"{0}\"]".format(self.op_v1_root_path),
                "cert_validity_days = 365",
                "cert_save_path = {0}".format(self.cert_save_dir),
                "save_cert_as_hex = true",
            ])
        with open(cfg_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        return cfg_path

    def _start_server(self, cfg_path, handler_cls=_StubESTHandler):
        srv = SecureServer(("127.0.0.1", 0), handler_cls, cfg_file=cfg_path)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, t

    def _https_request(self, port, method, path, client_cert=None, client_key_path=None, body=None, extra_chain=None, verify_server=True):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if verify_server:
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.check_hostname = True
            ctx.load_verify_locations(cafile=self.srv_ca_path)
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        if client_cert is not None and client_key_path is not None:
            cert_path = os.path.join(self.tmpdir.name, "cli_{0}.pem".format(next(tempfile._get_candidate_names())))
            with open(cert_path, "w", encoding="utf-8") as f:
                f.write(_to_pem(client_cert))
                if extra_chain:
                    for c in extra_chain:
                        f.write(_to_pem(c))
            ctx.load_cert_chain(certfile=cert_path, keyfile=client_key_path)

        raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        with ctx.wrap_socket(raw_sock, server_hostname="localhost") as tls_sock:
            req_lines = ["{0} {1} HTTP/1.1".format(method, path), "Host: localhost", "Connection: close"]
            if body is not None:
                body_bytes = body.encode("utf-8") if isinstance(body, str) else body
                req_lines.append("Content-Length: {0}".format(len(body_bytes)))
                req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8") + body_bytes
            else:
                req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8")
            tls_sock.sendall(req_bytes)
            resp = b""
            while True:
                chunk = tls_sock.recv(4096)
                if not chunk:
                    break
                resp += chunk
        head, _, resp_body = resp.partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0].decode("utf-8", errors="replace")
        status_code = int(status_line.split()[1])
        return status_code, resp_body.decode("utf-8", errors="replace")

    # --- Finding 1 & 5: Trust bundle startup validation & X.509v1 Root CA ---

    def test_01_trust_bundle_startup_validation_and_v1_root(self):
        # Valid v1 root + v3 issuing CA succeeds
        tb = TrustBundle.from_pem_file(self.op_trust_path)
        self.assertEqual(len(tb.roots), 2)
        self.assertEqual(len(tb.intermediates), 2)

        now = datetime.datetime.utcnow()
        past = now - datetime.timedelta(days=10)
        future = now + datetime.timedelta(days=365)

        def _tmp_pem(content):
            p = os.path.join(self.tmpdir.name, "tb_{0}.pem".format(next(tempfile._get_candidate_names())))
            with open(p, "w", encoding="utf-8") as f:
                f.write(content)
            return p

        # Root CA with invalid self-signature -> rejected
        bad_sig_pem = bytearray(self.op_v1_root_pem.encode("utf-8"))
        # Corrupt a byte in the base64 body before END CERTIFICATE
        idx = bad_sig_pem.rfind(b"-----END CERTIFICATE-----") - 10
        bad_sig_pem[idx] = ord("A") if bad_sig_pem[idx] != ord("A") else ord("B")
        with self.assertRaises(ValueError):
            TrustBundle.from_pem_file(_tmp_pem(bad_sig_pem.decode("utf-8") + _to_pem(self.op_int1)))

        # Intermediate CA without BasicConstraints -> rejected
        no_bc_int = _sign_cert("NoBC Int", _gen_key(), self.birth_root1.subject, self.birth_root1_key, past, future, include_bc=False)
        with self.assertRaises(ValueError):
            TrustBundle.from_pem_file(_tmp_pem(_to_pem(self.birth_root1) + _to_pem(no_bc_int)))

        # Leaf certificate configured as trust anchor -> rejected
        with self.assertRaises(ValueError):
            TrustBundle.from_pem_file(_tmp_pem(_to_pem(self.self_signed_leaf) + _to_pem(self.birth_int1)))

        # Intermediate CA unrelated to configured Root CA -> startup failure
        with self.assertRaises(ValueError):
            TrustBundle.from_pem_file(_tmp_pem(_to_pem(self.birth_root1) + _to_pem(self.op_int2)))

        # Expired CA certificate -> startup failure
        exp_root_key = _gen_key()
        exp_root = _sign_cert("Expired Root", exp_root_key, _name("Expired Root"), exp_root_key, now - datetime.timedelta(days=20), now - datetime.timedelta(days=1), is_ca=True, key_usage=self.ca_ku)
        exp_int = _sign_cert("Expired Int", _gen_key(), exp_root.subject, exp_root_key, now - datetime.timedelta(days=20), now - datetime.timedelta(days=1), is_ca=True, key_usage=self.ca_ku)
        with self.assertRaises(ValueError):
            TrustBundle.from_pem_file(_tmp_pem(_to_pem(exp_root) + _to_pem(exp_int)))

        # Missing authorized Issuing CA (root-only bundle) -> startup failure
        with self.assertRaises(ValueError):
            TrustBundle.from_pem_file(_tmp_pem(_to_pem(self.birth_root1)))

        # Overlapping Birth and Operational Issuing CA -> startup succeeds when operational signer is authorized
        overlap_cfg = self._write_cfg("true", self.op_trust_path, self.op_trust_path)
        srv_overlap = SecureServer(("127.0.0.1", 0), _StubESTHandler, cfg_file=overlap_cfg)
        srv_overlap.server_close()

    # --- Finding 3 & 4: Direct Root CA-signed leaf, unauthorized intermediate, and EKU purpose ---

    def test_02_direct_root_unauthorized_intermediate_and_eku_rejected(self):
        birth_tb = TrustBundle.from_pem_file(self.birth_trust_path)

        # Direct Root CA-signed device certificate -> rejected
        ok1, err1 = verify_client_cert_chain(X509CertChain([TlsliteX509().parse(_to_pem(self.direct_root_leaf))]), birth_tb)
        self.assertFalse(ok1)
        self.assertIn("Issuing CA", err1)

        # Unauthorized intermediate under approved Root CA -> rejected
        chain_unauth = X509CertChain([
            TlsliteX509().parse(_to_pem(self.unauth_int_leaf)),
            TlsliteX509().parse(_to_pem(self.unauth_int)),
        ])
        ok2, err2 = verify_client_cert_chain(chain_unauth, birth_tb)
        self.assertFalse(ok2)
        self.assertIn("approved Issuing CA", err2)

        # Certificate with serverAuth-only EKU -> rejected
        ok3, err3 = verify_client_cert_chain(X509CertChain([TlsliteX509().parse(_to_pem(self.server_eku_leaf))]), birth_tb)
        self.assertFalse(ok3)
        self.assertIn("id-kp-clientAuth", err3)

    # --- Finding 2: Multi-CRL, valid non-revoked, revoked, and expired CRL ---

    def test_03_crl_valid_revoked_and_expired_crl(self):
        cfg = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, birth_crl=self.birth_crl_path)
        srv, _ = self._start_server(cfg)
        try:
            csr1 = _make_csr_b64("AP-SERIAL-001", self.dev_rekey)
            code1, _ = self._https_request(srv.server_address[1], "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, csr1)
            self.assertEqual(code1, 200)

            csr2 = _make_csr_b64("AP-SERIAL-002", self.dev_rekey)
            code2, _ = self._https_request(srv.server_address[1], "POST", "/.well-known/est/simpleenroll", self.birth_leaf2, self.dev_key_path, csr2)
            self.assertEqual(code2, 200)

            csr_rev = _make_csr_b64("AP-REVOKED-001", self.dev_rekey)
            with self.assertRaises((ssl.SSLError, ConnectionResetError, BrokenPipeError, EOFError, IndexError)):
                self._https_request(srv.server_address[1], "POST", "/.well-known/est/simpleenroll", self.revoked_leaf, self.dev_key_path, csr_rev)
        finally:
            srv.shutdown()
            srv.server_close()

        # Expired CRL -> fail closed
        expired_tb = TrustBundle.from_pem_file(self.birth_trust_path, crl_path=self.expired_crl_path)
        ok, err = verify_client_cert_chain(X509CertChain([TlsliteX509().parse(_to_pem(self.birth_leaf1))]), expired_tb)
        self.assertFalse(ok)
        self.assertIn("CRL", err)

    # --- Finding 6: Full E2E integration with OpenSSL CA handler + v1 Root CA + server verification ---

    def test_04_e2e_openssl_ca_enroll_reenroll_cacerts_and_signing_not_invoked_on_reject(self):
        cfg = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, with_openssl_ca=True)
        srv, _ = self._start_server(cfg, handler_cls=ESTSrvHandler)
        try:
            port = srv.server_address[1]
            # 1. Enroll with Birth certificate (rekeying to dev_rekey)
            csr_enroll = _make_csr_b64("AP-SERIAL-001", self.dev_rekey)
            code1, body1 = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, csr_enroll)
            self.assertEqual(code1, 200)
            issued_certs = _p7_b64_to_certs(body1)
            self.assertGreaterEqual(len(issued_certs), 1)
            new_op_cert = issued_certs[0]
            self.assertEqual(new_op_cert.issuer, self.op_int1.subject)
            self.assertEqual(new_op_cert.subject, _name("AP-SERIAL-001"))
            self.assertEqual(
                new_op_cert.public_key().public_numbers(),
                self.dev_rekey.public_key().public_numbers(),
            )

            # 2. Use the newly issued operational cert (chaining to X.509v1 Root CA) for /simplereenroll
            new_key2 = _gen_key()
            csr_reenroll = _make_csr_b64("AP-SERIAL-001", new_key2)
            code2, body2 = self._https_request(port, "POST", "/.well-known/est/simplereenroll", new_op_cert, self.rekey_path, csr_reenroll)
            self.assertEqual(code2, 200)
            reenrolled = _p7_b64_to_certs(body2)
            self.assertEqual(reenrolled[0].issuer, self.op_int1.subject)

            # 3. Use newly issued operational cert for /cacerts
            code3, body3 = self._https_request(port, "GET", "/.well-known/est/cacerts", new_op_cert, self.rekey_path)
            self.assertEqual(code3, 200)
            ca_certs = _p7_b64_to_certs(body3)
            self.assertGreaterEqual(len(ca_certs), 2)

            # 4. Rejected requests must NOT invoke CA signing
            with patch("examples.ca_handler.openssl_ca_handler.CAhandler.enroll") as mock_enroll:
                code_bad_role, _ = self._https_request(port, "POST", "/.well-known/est/simplereenroll", self.birth_leaf1, self.dev_key_path, csr_enroll)
                self.assertEqual(code_bad_role, 401)
                code_bad_id, _ = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, _make_csr_b64("AP-OTHER-999", self.dev_rekey))
                self.assertEqual(code_bad_id, 400)
                mock_enroll.assert_not_called()
        finally:
            srv.shutdown()
            srv.server_close()

    # --- Finding 6: Real TLS session resumption, SRP, PHA, unauthenticated HTTP, legacy mode ---

    def test_05_real_tls_session_resumption_srp_and_unauthenticated_http(self):
        srp_db_path = os.path.join(self.tmpdir.name, "srp.db")
        vdb = VerifierDB(srp_db_path)
        vdb.create()
        vdb["testuser"] = VerifierDB.makeVerifier("testuser", "testpass", 1536)

        cfg = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, srp_db=srp_db_path)
        srv, _ = self._start_server(cfg)
        try:
            port = srv.server_address[1]
            # Real TLS session resumption test with tlslite client
            sock1 = socket.create_connection(("127.0.0.1", port), timeout=5)
            tls1 = TLSConnection(sock1)
            cli_chain = X509CertChain([TlsliteX509().parse(_to_pem(self.birth_leaf1))])
            cli_key = parsePEMKey(_key_to_pem(self.dev_key), private=True, implementations=["python"])
            tls1.handshakeClientCert(certChain=cli_chain, privateKey=cli_key)
            saved_session = tls1.session
            sock1.close()

            # Attempt to resume session without cert; server must not resume (sessionCache=None) and must require full handshake
            sock2 = socket.create_connection(("127.0.0.1", port), timeout=5)
            tls2 = TLSConnection(sock2)
            try:
                tls2.handshakeClientCert(session=saved_session)
                tls2.write(b"GET /.well-known/est/cacerts HTTP/1.1\r\nHost: localhost\r\n\r\n")
                resp2 = tls2.read()
                self.assertEqual(resp2, b"")
            except (TLSError, OSError):
                pass
            sock2.close()

            # Unauthenticated HTTP / missing client cert rejected at TLS layer before HTTP
            with self.assertRaises((ssl.SSLError, ConnectionResetError, BrokenPipeError, EOFError, IndexError)):
                self._https_request(port, "GET", "/.well-known/est/cacerts")

            # SRP rejected
            sock3 = socket.create_connection(("127.0.0.1", port), timeout=5)
            tls3 = TLSConnection(sock3)
            with self.assertRaises(TLSError):
                tls3.handshakeClientSRP("testuser", "testpass")
            sock3.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_06_multiple_ca_hierarchies_and_legacy_mode(self):
        cfg_strict = self._write_cfg("true", self.birth_trust_path, self.op_trust_path)
        srv_s, _ = self._start_server(cfg_strict)
        try:
            port = srv_s.server_address[1]
            csr2 = _make_csr_b64("AP-SERIAL-002", self.dev_rekey)
            c1, _ = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf2, self.dev_key_path, csr2)
            self.assertEqual(c1, 200)
            c2, _ = self._https_request(port, "POST", "/.well-known/est/simplereenroll", self.op_leaf2, self.dev_key_path, csr2)
            self.assertEqual(c2, 200)
            c3, _ = self._https_request(port, "GET", "/.well-known/est/cacerts", self.op_leaf2, self.dev_key_path)
            self.assertEqual(c3, 200)
        finally:
            srv_s.shutdown()
            srv_s.server_close()

        cfg_legacy = self._write_cfg("false")
        srv_l, _ = self._start_server(cfg_legacy)
        try:
            port_l = srv_l.server_address[1]
            csr = _make_csr_b64("AP-SERIAL-001", self.dev_key)
            cl1, _ = self._https_request(port_l, "POST", "/.well-known/est/simpleenroll", self.self_signed_leaf, self.dev_key_path, csr, verify_server=False)
            self.assertEqual(cl1, 200)
            cl2, _ = self._https_request(port_l, "GET", "/.well-known/est/cacerts", verify_server=False)
            self.assertEqual(cl2, 200)
        finally:
            srv_l.shutdown()
            srv_l.server_close()

    def test_07_restored_client_cert_csr_endpoint_and_bundle_rejections(self):
        # Missing, empty, and malformed trust bundles rejected at startup
        empty_file = os.path.join(self.tmpdir.name, "empty_bundle.pem")
        with open(empty_file, "w", encoding="utf-8") as f:
            f.write("")
        malformed_file = os.path.join(self.tmpdir.name, "malformed_bundle.pem")
        with open(malformed_file, "w", encoding="utf-8") as f:
            f.write("-----BEGIN CERTIFICATE-----\nnot-valid-base64\n-----END CERTIFICATE-----\n")

        for bad_birth, bad_op in [
            ("/nonexistent/birth-trust.pem", self.op_trust_path),
            (self.birth_trust_path, "/nonexistent/operational-trust.pem"),
            (empty_file, self.op_trust_path),
            (malformed_file, self.op_trust_path),
        ]:
            bad_cfg = self._write_cfg("true", bad_birth, bad_op)
            with self.assertRaises(ValueError):
                SecureServer(("127.0.0.1", 0), _StubESTHandler, cfg_file=bad_cfg)

        cfg = self._write_cfg("true", self.birth_trust_path, self.op_trust_path)
        srv, _ = self._start_server(cfg)
        try:
            port = srv.server_address[1]
            csr = _make_csr_b64("AP-SERIAL-001", self.dev_rekey)

            # Expired, not-yet-valid, unknown CA, and self-signed client certs rejected by StrictMTLSChecker
            for cert, expected_substr in [
                (self.expired_leaf, "certificate has expired"),
                (self.not_yet_valid_leaf, "certificate is not yet valid"),
                (self.unknown_ca_leaf, "unable to get local issuer certificate"),
                (self.self_signed_leaf, "self-signed certificate"),
            ]:
                with self.assertLogs("est_proxy", level="WARNING") as cm:
                    with self.assertRaises((ssl.SSLError, ConnectionResetError, BrokenPipeError, EOFError, IndexError)):
                        self._https_request(port, "POST", "/.well-known/est/simpleenroll", cert, self.dev_key_path, csr)
                self.assertTrue(any(expected_substr in msg for msg in cm.output), cm.output)

            # Certificate and private key mismatch rejected on TLS client load/handshake
            with self.assertRaises(ssl.SSLError):
                self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.rekey_path, csr)

            # Invalid CSR signature rejected with 400
            bad_sig_csr = _make_csr_b64("AP-SERIAL-001", self.dev_rekey, corrupt_sig=True)
            code_sig, body_sig = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, bad_sig_csr)
            self.assertEqual(code_sig, 400)
            self.assertIn("Invalid CSR signature", body_sig)

            # Operational certificate used for /simpleenroll -> 401
            code_op_enroll, _ = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.op_leaf1, self.dev_key_path, csr)
            self.assertEqual(code_op_enroll, 401)

            # Birth certificate used for /cacerts -> 401
            code_birth_ca, _ = self._https_request(port, "GET", "/.well-known/est/cacerts", self.birth_leaf1, self.dev_key_path)
            self.assertEqual(code_birth_ca, 401)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_08_tls12_and_tls13_session_resumption_and_psk_disabled(self):
        cfg = self._write_cfg("true", self.birth_trust_path, self.op_trust_path)
        srv, _ = self._start_server(cfg)
        try:
            port = srv.server_address[1]
            cli_chain = X509CertChain([TlsliteX509().parse(_to_pem(self.birth_leaf1))])
            cli_key = parsePEMKey(_key_to_pem(self.dev_key), private=True, implementations=["python"])
            csr = _make_csr_b64("AP-SERIAL-001", self.dev_rekey)

            for label, min_ver, max_ver in [
                ("tls12", (3, 3), (3, 3)),
                ("tls13", (3, 4), (3, 4)),
            ]:
                with self.subTest(protocol=label):
                    hs = HandshakeSettings()
                    hs.minVersion = min_ver
                    hs.maxVersion = max_ver

                    # 1. Authenticated birth cert handshake + /simpleenroll request
                    sock1 = socket.create_connection(("127.0.0.1", port), timeout=5)
                    tls1 = TLSConnection(sock1)
                    tls1.handshakeClientCert(certChain=cli_chain, privateKey=cli_key, settings=hs)
                    self.assertEqual(tls1.version, max_ver)
                    req1 = (
                        "POST /.well-known/est/simpleenroll HTTP/1.1\r\n"
                        "Host: localhost\r\n"
                        "Content-Length: {0}\r\n"
                        "Connection: close\r\n\r\n{1}"
                    ).format(len(csr), csr).encode("utf-8")
                    tls1.write(req1)
                    resp1 = b""
                    while True:
                        chunk = tls1.read()
                        if not chunk:
                            break
                        resp1 += chunk
                    self.assertTrue(resp1.startswith(b"HTTP/1.1 200"))
                    saved_session = tls1.session
                    sock1.close()

                    # 2. Attempt resumption without client cert -> server must not resume and must reject with TLSNoAuthenticationError
                    sock2 = socket.create_connection(("127.0.0.1", port), timeout=5)
                    tls2 = TLSConnection(sock2)
                    with self.assertLogs("est_proxy", level="WARNING") as cm:
                        try:
                            tls2.handshakeClientCert(session=saved_session, settings=hs)
                            self.assertFalse(tls2.resumed)
                            tls2.write(req1)
                            resp2 = tls2.read()
                            self.assertEqual(resp2, b"")
                        except (TLSError, OSError):
                            pass
                    sock2.close()
                    self.assertTrue(
                        any("TLSNoAuthenticationError" in msg or "without client certificate" in msg for msg in cm.output),
                        cm.output,
                    )

            # Verify strict mode disables tickets, PSK, and sessionCache on HandshakeSettings
            from est_proxy.helper import hssrv_options_get
            opts = hssrv_options_get(srv.logger, srv.config_dic)
            self.assertIsNone(opts["sessionCache"])
            self.assertEqual(opts["settings"].ticket_count, 0)
            self.assertEqual(opts["settings"].ticketKeys, [])
            self.assertEqual(opts["settings"].pskConfigs, [])
            self.assertEqual(opts["settings"].psk_modes, [])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_09_startup_ca_eku_purpose_validation(self):
        now = datetime.datetime.utcnow()
        past = now - datetime.timedelta(days=10)
        future = now + datetime.timedelta(days=365)

        def _tmp_pem(content):
            p = os.path.join(self.tmpdir.name, "eku_tb_{0}.pem".format(next(tempfile._get_candidate_names())))
            with open(p, "w", encoding="utf-8") as f:
                f.write(content)
            return p

        # Root CA restricted to serverAuth only -> rejected at startup
        srv_root_key = _gen_key()
        srv_root = _sign_cert(
            "ServerOnly Root",
            srv_root_key,
            _name("ServerOnly Root"),
            srv_root_key,
            past,
            future,
            is_ca=True,
            key_usage=self.ca_ku,
            eku=[ExtendedKeyUsageOID.SERVER_AUTH],
        )
        srv_int = _sign_cert("Child Int", _gen_key(), srv_root.subject, srv_root_key, past, future, is_ca=True, key_usage=self.ca_ku)
        with self.assertRaises(ValueError) as ctx1:
            TrustBundle.from_pem_file(_tmp_pem(_to_pem(srv_root) + _to_pem(srv_int)))
        self.assertIn("id-kp-clientAuth", str(ctx1.exception))

        # Intermediate CA restricted to serverAuth only -> rejected at startup
        bad_int = _sign_cert(
            "ServerOnly Int",
            _gen_key(),
            self.birth_root1.subject,
            self.birth_root1_key,
            past,
            future,
            is_ca=True,
            key_usage=self.ca_ku,
            eku=[ExtendedKeyUsageOID.SERVER_AUTH],
        )
        with self.assertRaises(ValueError) as ctx2:
            TrustBundle.from_pem_file(_tmp_pem(_to_pem(self.birth_root1) + _to_pem(bad_int)))
        self.assertIn("id-kp-clientAuth", str(ctx2.exception))

        # CA without EKU restrictions (plus v1 Root CA without BasicConstraints/EKU) -> accepted
        tb = TrustBundle.from_pem_file(self.op_trust_path)
        self.assertEqual(len(tb.roots), 2)
        self.assertEqual(len(tb.intermediates), 2)

    # --- PR Review Finding 1: Default strict mTLS policy ---

    def test_10_default_strict_mtls_policy(self):
        # 1. strict_mtls absent with valid trust bundles -> strict mode enabled
        cfg_absent = self._write_cfg(None, self.birth_trust_path, self.op_trust_path)
        srv, _ = self._start_server(cfg_absent)
        try:
            self.assertTrue(srv.strict_mtls)
            csr = _make_csr_b64("AP-SERIAL-001", self.dev_rekey)
            # Untrusted cert rejected when flag absent
            with self.assertRaises((ssl.SSLError, ConnectionResetError, BrokenPipeError, EOFError, IndexError)):
                self._https_request(srv.server_address[1], "POST", "/.well-known/est/simpleenroll", self.self_signed_leaf, self.dev_key_path, csr)
            # Trusted birth cert accepted
            code, _ = self._https_request(srv.server_address[1], "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, csr)
            self.assertEqual(code, 200)
        finally:
            srv.shutdown()
            srv.server_close()

        # 2. strict_mtls absent without trust bundles -> startup failure (default paths missing)
        cfg_no_bundles = self._write_cfg(None)
        with self.assertRaises(ValueError):
            SecureServer(("127.0.0.1", 0), _StubESTHandler, cfg_file=cfg_no_bundles)

        # 3. Invalid strict_mtls boolean -> startup failure
        cfg_bad_bool = self._write_cfg("maybe", self.birth_trust_path, self.op_trust_path)
        with self.assertRaises(ValueError):
            SecureServer(("127.0.0.1", 0), _StubESTHandler, cfg_file=cfg_bad_bool)

    # --- PR Review Finding 2: CSR extension restrictions ---

    def test_11_csr_extension_restrictions_and_ca_profile(self):
        from examples.ca_handler.openssl_ca_handler import CAhandler
        import logging

        now = datetime.datetime.utcnow()
        past = now - datetime.timedelta(days=10)
        future = now + datetime.timedelta(days=365)

        def _make_custom_csr_b64(cn, key, extensions):
            builder = x509.CertificateSigningRequestBuilder().subject_name(_name(cn))
            for ext_val, crit in extensions:
                builder = builder.add_extension(ext_val, critical=crit)
            csr = builder.sign(key, hashes.SHA256())
            return base64.b64encode(csr.public_bytes(serialization.Encoding.DER)).decode("ascii")

        # 1. Strict mTLS + OpenSSL CA handler: check issued cert extensions & reject unauthorized CSR extensions
        cfg = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, with_openssl_ca=True)
        srv, _ = self._start_server(cfg, handler_cls=ESTSrvHandler)
        try:
            port = srv.server_address[1]
            # Standard AX-835 CSR without extensions -> 200 & CA:FALSE & CA-controlled extensions
            ax835_csr = _make_csr_b64("AP-SERIAL-001", self.dev_rekey)
            code_ok, body_ok = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, ax835_csr)
            self.assertEqual(code_ok, 200)
            issued = _p7_b64_to_certs(body_ok)[0]
            bc = issued.extensions.get_extension_for_oid(x509.oid.ExtensionOID.BASIC_CONSTRAINTS).value
            self.assertFalse(bc.ca)
            eku = issued.extensions.get_extension_for_oid(x509.oid.ExtensionOID.EXTENDED_KEY_USAGE).value
            self.assertIn(ExtendedKeyUsageOID.CLIENT_AUTH, eku)
            ku = issued.extensions.get_extension_for_oid(x509.oid.ExtensionOID.KEY_USAGE).value
            self.assertTrue(ku.digital_signature)
            self.assertFalse(ku.key_cert_sign)

            # Reject CSR requesting CA:TRUE, keyCertSign, unauthorized EKU, unsupported ext, or unauthorized SAN
            bad_csrs = [
                _make_custom_csr_b64("AP-SERIAL-001", self.dev_rekey, [(x509.BasicConstraints(ca=True, path_length=None), True)]),
                _make_custom_csr_b64("AP-SERIAL-001", self.dev_rekey, [(self.ca_ku, True)]),
                _make_custom_csr_b64("AP-SERIAL-001", self.dev_rekey, [(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), False)]),
                _make_custom_csr_b64("AP-SERIAL-001", self.dev_rekey, [(x509.SubjectKeyIdentifier.from_public_key(self.dev_rekey.public_key()), False)]),
                _make_custom_csr_b64("AP-SERIAL-001", self.dev_rekey, [(x509.SubjectAlternativeName([x509.DNSName("rogue.example.com")]), False)]),
            ]
            before_files = set(os.listdir(self.cert_save_dir))
            for bad_csr in bad_csrs:
                code_bad, _ = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, bad_csr)
                self.assertEqual(code_bad, 400)
            after_files = set(os.listdir(self.cert_save_dir))
            self.assertEqual(before_files, after_files)
        finally:
            srv.shutdown()
            srv.server_close()

        # 2. Legacy mode (strict_mtls = false) directly on OpenSSL CAhandler: still rejects unauthorized CSR extensions and allows authorized SAN
        legacy_cfg = self._write_cfg("false", with_openssl_ca=True)
        with CAhandler(legacy_cfg, logging.getLogger("test_est")) as handler:
            before_files = set(os.listdir(self.cert_save_dir))
            err_ca, cert_ca, _ = handler.enroll(_make_custom_csr_b64("AP-SERIAL-001", self.dev_rekey, [(x509.BasicConstraints(ca=True, path_length=None), True)]))
            self.assertIsNotNone(err_ca)
            self.assertIn("Unauthorized CSR extension", err_ca)
            self.assertIsNone(cert_ca)

            err_ku, cert_ku, _ = handler.enroll(_make_custom_csr_b64("AP-SERIAL-001", self.dev_rekey, [(self.ca_ku, True)]))
            self.assertIsNotNone(err_ku)
            self.assertIsNone(cert_ku)
            self.assertEqual(before_files, set(os.listdir(self.cert_save_dir)))

            # Authorized SAN in CSR is preserved
            san_csr = _make_custom_csr_b64("AP-SERIAL-001", self.dev_rekey, [(x509.SubjectAlternativeName([x509.DNSName("ap1.example.com")]), False)])
            err_ok, cert_ok, _ = handler.enroll(san_csr)
            self.assertIsNone(err_ok)
            parsed = x509.load_pem_x509_certificate(cert_ok.encode("utf-8"))
            san_ext = parsed.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            self.assertEqual([x509.DNSName("ap1.example.com")], list(san_ext))

    # --- PR Review Finding 3: Operational signing CA validation at startup ---

    def test_12_operational_signing_ca_startup_validation(self):
        from est_proxy.mtls import validate_operational_signing_ca

        op_tb = TrustBundle.from_pem_file(self.op_trust_path)

        # 1. Authorized Operational Issuing CA under X.509v1 Root CA -> succeeds
        validate_operational_signing_ca(self.op_int1_cert_path, op_tb, signing_key_path=self.op_int1_key_path)

        # 2. Second approved Operational Issuing CA (migration) -> succeeds
        op_int2_path = os.path.join(self.tmpdir.name, "op-int2.crt.pem")
        op_int2_key_path = os.path.join(self.tmpdir.name, "op-int2.key.pem")
        with open(op_int2_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(self.op_int2))
        with open(op_int2_key_path, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(self.op_int2_key))
        validate_operational_signing_ca(op_int2_path, op_tb, signing_key_path=op_int2_key_path)

        # 3. Direct Root CA as operational signer -> rejected
        with self.assertRaises(ValueError):
            validate_operational_signing_ca(self.op_v1_root_path, op_tb, signing_key_path=self.op_int1_key_path)

        # 4. Birth-only Issuing CA as operational signer -> rejected
        birth_int1_path = os.path.join(self.tmpdir.name, "birth-int1.crt.pem")
        with open(birth_int1_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(self.birth_int1))
        with self.assertRaises(ValueError):
            validate_operational_signing_ca(birth_int1_path, op_tb, signing_key_path=self.op_int1_key_path)

        # 5. Unauthorized intermediate under trusted Root CA -> rejected
        unauth_op_int = _sign_cert("Unauth Op Int", _gen_key(), self.op_v1_root.subject, self.op_v1_root_key, datetime.datetime.utcnow() - datetime.timedelta(days=1), datetime.datetime.utcnow() + datetime.timedelta(days=30), is_ca=True, key_usage=self.ca_ku)
        unauth_op_int_path = os.path.join(self.tmpdir.name, "unauth-op-int.crt.pem")
        with open(unauth_op_int_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(unauth_op_int))
        with self.assertRaises(ValueError):
            validate_operational_signing_ca(unauth_op_int_path, op_tb, signing_key_path=self.op_int1_key_path)

        # 6. Expired signing CA -> rejected
        exp_op_int = _sign_cert("Expired Op Int", _gen_key(), self.op_v1_root.subject, self.op_v1_root_key, datetime.datetime.utcnow() - datetime.timedelta(days=20), datetime.datetime.utcnow() - datetime.timedelta(days=1), is_ca=True, key_usage=self.ca_ku)
        exp_op_int_path = os.path.join(self.tmpdir.name, "exp-op-int.crt.pem")
        with open(exp_op_int_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(exp_op_int))
        with self.assertRaises(ValueError):
            validate_operational_signing_ca(exp_op_int_path, op_tb, signing_key_path=self.op_int1_key_path)

        # 7. Missing signing CA -> SecureServer startup fails
        bad_ca_cfg = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, include_cahandler=False)
        with open(bad_ca_cfg, "a", encoding="utf-8") as f:
            f.write("[CAhandler]\nhandler_file = examples.ca_handler.openssl_ca_handler\nissuing_ca_cert = /nonexistent/ca.pem\nissuing_ca_key = {0}\n".format(self.op_int1_key_path))
        with self.assertRaises(ValueError):
            SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=bad_ca_cfg)

    def test_13_cahandler_enforcement_and_signing_key_validation(self):
        # 1. Missing [CAhandler] in strict mode -> rejected at startup
        cfg_missing_ca = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, include_cahandler=False)
        with self.assertRaises(ValueError):
            SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_missing_ca)

        # 2. Unsupported CA handler -> rejected at startup
        cfg_unsup = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, include_cahandler=False)
        with open(cfg_unsup, "a", encoding="utf-8") as f:
            f.write("[CAhandler]\nhandler_file = examples/ca_handler/certifier_ca_handler.py\n")
        with self.assertRaises(ValueError):
            SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_unsup)

        # 3. Presence of issuing_ca_cert + issuing_ca_key with unsupported handler cannot bypass validation
        cfg_bypass = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, include_cahandler=False)
        with open(cfg_bypass, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples/ca_handler/certifier_ca_handler.py\n"
                "issuing_ca_cert = {0}\n"
                "issuing_ca_key = {1}\n".format(self.op_int1_cert_path, self.op_int1_key_path)
            )
        with self.assertRaises(ValueError):
            SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_bypass)

        # 4. File-path format for OpenSSL CA handler -> accepted
        cfg_filepath = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, include_cahandler=False)
        with open(cfg_filepath, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples/ca_handler/openssl_ca_handler.py\n"
                "issuing_ca_cert = {0}\n"
                "issuing_ca_key = {1}\n"
                "ca_cert_chain_list = [\"{2}\"]\n".format(
                    self.op_int1_cert_path, self.op_int1_key_path, self.op_v1_root_path
                )
            )
        srv_fp = SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_filepath)
        srv_fp.server_close()

        # 5. Missing / malformed operational signing key -> rejected
        cfg_missing_key = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, include_cahandler=False)
        with open(cfg_missing_key, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_cert = {0}\n"
                "issuing_ca_key = /nonexistent/key.pem\n".format(self.op_int1_cert_path)
            )
        with self.assertRaises(ValueError):
            SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_missing_key)

        malformed_key_path = os.path.join(self.tmpdir.name, "malformed_op.key.pem")
        with open(malformed_key_path, "w", encoding="utf-8") as f:
            f.write("not a pem key")
        cfg_malformed_key = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, include_cahandler=False)
        with open(cfg_malformed_key, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_cert = {0}\n"
                "issuing_ca_key = {1}\n".format(self.op_int1_cert_path, malformed_key_path)
            )
        with self.assertRaises(ValueError):
            SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_malformed_key)

        # 6. Mismatched operational signing key -> rejected
        cfg_mismatch_key = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, include_cahandler=False)
        with open(cfg_mismatch_key, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_cert = {0}\n"
                "issuing_ca_key = {1}\n".format(self.op_int1_cert_path, self.dev_key_path)
            )
        with self.assertRaises(ValueError):
            SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_mismatch_key)

        # 7. Encrypted signing key with correct passphrase -> accepted; wrong passphrase -> rejected without leaking passphrase
        enc_pass = "s3cr3t-passphrase"
        enc_key_path = os.path.join(self.tmpdir.name, "op_int1_enc.key.pem")
        enc_pem = self.op_int1_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(enc_pass.encode("utf-8")),
        )
        with open(enc_key_path, "wb") as f:
            f.write(enc_pem)

        cfg_enc_ok = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, include_cahandler=False)
        with open(cfg_enc_ok, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_cert = {0}\n"
                "issuing_ca_key = {1}\n"
                "issuing_ca_key_passphrase = {2}\n"
                "ca_cert_chain_list = [\"{3}\"]\n".format(
                    self.op_int1_cert_path, enc_key_path, enc_pass, self.op_v1_root_path
                )
            )
        srv_enc = SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_enc_ok)
        srv_enc.server_close()

        wrong_pass = "wrong-passphrase-secret"
        cfg_enc_bad = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, include_cahandler=False)
        with open(cfg_enc_bad, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_cert = {0}\n"
                "issuing_ca_key = {1}\n"
                "issuing_ca_key_passphrase = {2}\n".format(self.op_int1_cert_path, enc_key_path, wrong_pass)
            )
        with self.assertRaises(ValueError) as ctx_bad_pass:
            SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_enc_bad)
        self.assertNotIn(wrong_pass, str(ctx_bad_pass.exception))

    # --- Final Review Findings A & B: CA handler normalization, no strict fallback, UTF-8 passphrase E2E ---

    def test_14_cahandler_normalization_no_fallback_and_utf8_passphrase_e2e(self):
        from est_proxy.helper import ca_handler_get

        # 1. Normalization consistency across module name, file path, and ./ file path
        for raw_spec in [
            "examples.ca_handler.openssl_ca_handler",
            "examples/ca_handler/openssl_ca_handler.py",
            "./examples/ca_handler/openssl_ca_handler.py",
        ]:
            self.assertEqual(
                ca_handler_get(Mock(), raw_spec),
                "examples.ca_handler.openssl_ca_handler",
            )

        # 2. Strict-mode startup rejects CA handler import failure
        cfg_ok = self._write_cfg("true", self.birth_trust_path, self.op_trust_path)
        with patch("est_proxy.secureserver.importlib.import_module", side_effect=ImportError("boom")):
            with self.assertRaises(ValueError) as ctx_imp:
                SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_ok)
            self.assertIn("failed to import", str(ctx_imp.exception))

        # 3. Strict mode ESTSrvHandler._config_load never falls back to est_proxy.ca_handler
        handler_strict = ESTSrvHandler.__new__(ESTSrvHandler)
        handler_strict.logger = Mock()
        handler_strict.cfg_file = cfg_ok
        handler_strict.strict_mtls = True
        handler_strict.cahandler = None
        with patch("est_proxy.est_handler.importlib.import_module", side_effect=ImportError("boom")):
            with self.assertRaises(ImportError):
                handler_strict._config_load()

        # 4. Explicit legacy mode preserves fallback to est_proxy.ca_handler
        cfg_legacy_fb = self._write_cfg("false")
        with open(cfg_legacy_fb, "a", encoding="utf-8") as f:
            f.write("[CAhandler]\nhandler_file = nonexistent.ca_handler\n")
        handler_legacy = ESTSrvHandler.__new__(ESTSrvHandler)
        handler_legacy.logger = Mock()
        handler_legacy.cfg_file = cfg_legacy_fb
        handler_legacy.strict_mtls = False
        handler_legacy.cahandler = None
        fallback_mod = Mock()
        fallback_mod.CAhandler = "fallback_ca_handler"
        with patch("est_proxy.est_handler.importlib.import_module", side_effect=[ImportError("missing"), fallback_mod]):
            handler_legacy._config_load()
        self.assertEqual(handler_legacy.cahandler, "fallback_ca_handler")

        # 5. Actual certificate issuance with ./examples/ca_handler/openssl_ca_handler.py AND non-ASCII UTF-8 passphrase
        utf8_pass = "pässwörd-🔐-utf8"
        utf8_key_path = os.path.join(self.tmpdir.name, "op_int1_utf8.key.pem")
        utf8_pem = self.op_int1_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(utf8_pass.encode("utf-8")),
        )
        with open(utf8_key_path, "wb") as f:
            f.write(utf8_pem)

        cfg_utf8 = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, include_cahandler=False)
        with open(cfg_utf8, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = ./examples/ca_handler/openssl_ca_handler.py\n"
                "issuing_ca_key = {0}\n"
                "issuing_ca_cert = {1}\n"
                "issuing_ca_crl = {2}\n"
                "issuing_ca_key_passphrase = {3}\n"
                "ca_cert_chain_list = [\"{4}\"]\n"
                "cert_validity_days = 365\n"
                "cert_save_path = {5}\n"
                "save_cert_as_hex = true\n".format(
                    utf8_key_path,
                    self.op_int1_cert_path,
                    self.op_int1_crl_path,
                    utf8_pass,
                    self.op_v1_root_path,
                    self.cert_save_dir,
                )
            )
        srv, _ = self._start_server(cfg_utf8, handler_cls=ESTSrvHandler)
        try:
            port = srv.server_address[1]
            csr = _make_csr_b64("AP-SERIAL-001", self.dev_rekey)
            code1, body1 = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, csr)
            self.assertEqual(code1, 200)
            issued_cert = _p7_b64_to_certs(body1)[0]
            self.assertEqual(issued_cert.issuer, self.op_int1.subject)

            csr2 = _make_csr_b64("AP-SERIAL-001", _gen_key())
            code2, _ = self._https_request(port, "POST", "/.well-known/est/simplereenroll", issued_cert, self.rekey_path, csr2)
            self.assertEqual(code2, 200)

            code3, _ = self._https_request(port, "GET", "/.well-known/est/cacerts", issued_cert, self.rekey_path)
            self.assertEqual(code3, 200)
        finally:
            srv.shutdown()
            srv.server_close()

    # --- Final Finding 1: Duplicate SAN prevention and safe operational certificate profile ---

    def test_15_openssl_ca_profile_dedup_and_safe_extensions(self):
        from examples.ca_handler.openssl_ca_handler import CAhandler
        import logging

        def _write_openssl_conf(ext_lines):
            p = os.path.join(self.tmpdir.name, "ext_{0}.cnf".format(next(tempfile._get_candidate_names())))
            content = "[extensions]\n" + "\n".join(ext_lines) + "\n"
            with open(p, "w", encoding="utf-8") as f:
                f.write(content)
            return p

        def _make_san_csr(cn, dns_name):
            csr = (
                x509.CertificateSigningRequestBuilder()
                .subject_name(_name(cn))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
                .sign(self.dev_rekey, hashes.SHA256())
            )
            return base64.b64encode(csr.public_bytes(serialization.Encoding.DER)).decode("ascii")

        legacy_cfg = self._write_cfg("false", with_openssl_ca=True)

        # 1. Valid custom openssl_conf profile + identical SAN in CSR -> exactly 1 SAN, CA:FALSE, SKI, AKI, clientAuth, serverAuth
        valid_conf = _write_openssl_conf([
            "subjectKeyIdentifier = hash",
            "authorityKeyIdentifier = keyid:always,issuer:always",
            "basicConstraints = critical, CA:FALSE",
            "keyUsage = critical, digitalSignature, keyEncipherment",
            "extendedKeyUsage = clientAuth, serverAuth",
            "subjectAltName = DNS:ap1.example.com",
        ])
        with CAhandler(legacy_cfg, logging.getLogger("test_est")) as h:
            h.openssl_conf = valid_conf
            err, cert_pem, _ = h.enroll(_make_san_csr("AP-SERIAL-001", "ap1.example.com"))
            self.assertIsNone(err)
            cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
            san_exts = [e for e in cert.extensions if e.oid == x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME]
            self.assertEqual(len(san_exts), 1)
            self.assertEqual(list(san_exts[0].value), [x509.DNSName("ap1.example.com")])
            self.assertFalse(cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.BASIC_CONSTRAINTS).value.ca)
            self.assertIsNotNone(cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_KEY_IDENTIFIER))
            self.assertIsNotNone(cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.AUTHORITY_KEY_IDENTIFIER))
            eku = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.EXTENDED_KEY_USAGE).value
            self.assertIn(ExtendedKeyUsageOID.CLIENT_AUTH, eku)
            self.assertIn(ExtendedKeyUsageOID.SERVER_AUTH, eku)

        # 2. Conflicting SAN between CSR and openssl_conf -> rejected, no cert persisted
        before_files = set(os.listdir(self.cert_save_dir))
        with CAhandler(legacy_cfg, logging.getLogger("test_est")) as h:
            h.openssl_conf = valid_conf
            err_conflict, cert_conflict, _ = h.enroll(_make_san_csr("AP-SERIAL-001", "other.example.com"))
            self.assertIn("Conflicting subjectAltName", err_conflict)
            self.assertIsNone(cert_conflict)
        self.assertEqual(before_files, set(os.listdir(self.cert_save_dir)))

        # 3. Unsafe signing profiles (CA:TRUE, keyCertSign, cRLSign, missing clientAuth EKU) -> rejected, no cert persisted
        ax835_csr = _make_csr_b64("AP-SERIAL-001", self.dev_rekey)
        unsafe_profiles = [
            [
                "subjectKeyIdentifier = hash",
                "authorityKeyIdentifier = keyid:always,issuer:always",
                "basicConstraints = critical, CA:TRUE",
                "keyUsage = critical, digitalSignature",
                "extendedKeyUsage = clientAuth",
            ],
            [
                "subjectKeyIdentifier = hash",
                "authorityKeyIdentifier = keyid:always,issuer:always",
                "basicConstraints = critical, CA:FALSE",
                "keyUsage = critical, digitalSignature, keyCertSign",
                "extendedKeyUsage = clientAuth",
            ],
            [
                "subjectKeyIdentifier = hash",
                "authorityKeyIdentifier = keyid:always,issuer:always",
                "basicConstraints = critical, CA:FALSE",
                "keyUsage = critical, digitalSignature, cRLSign",
                "extendedKeyUsage = clientAuth",
            ],
            [
                "subjectKeyIdentifier = hash",
                "authorityKeyIdentifier = keyid:always,issuer:always",
                "basicConstraints = critical, CA:FALSE",
                "keyUsage = critical, digitalSignature",
                "extendedKeyUsage = serverAuth",
            ],
        ]
        for prof_lines in unsafe_profiles:
            bad_conf = _write_openssl_conf(prof_lines)
            with CAhandler(legacy_cfg, logging.getLogger("test_est")) as h:
                h.openssl_conf = bad_conf
                err_bad, cert_bad, _ = h.enroll(ax835_csr)
                self.assertIn("Unsafe operational certificate profile", err_bad)
                self.assertIsNone(cert_bad)
        self.assertEqual(before_files, set(os.listdir(self.cert_save_dir)))

    # --- Final SAN Authorization Edge Case: profile-only SAN in strict mode ---

    def test_16_profile_only_san_rejected_in_strict_mode_and_e2e_https(self):
        from examples.ca_handler.openssl_ca_handler import CAhandler
        import logging

        def _write_openssl_conf(ext_lines):
            p = os.path.join(self.tmpdir.name, "san_edge_{0}.cnf".format(next(tempfile._get_candidate_names())))
            with open(p, "w", encoding="utf-8") as f:
                f.write("[extensions]\n" + "\n".join(ext_lines) + "\n")
            return p

        profile_with_san = _write_openssl_conf([
            "subjectKeyIdentifier = hash",
            "authorityKeyIdentifier = keyid:always,issuer:always",
            "basicConstraints = critical, CA:FALSE",
            "keyUsage = critical, digitalSignature, keyEncipherment",
            "extendedKeyUsage = clientAuth, serverAuth",
            "subjectAltName = DNS:ap1.example.com",
        ])
        profile_without_san = _write_openssl_conf([
            "subjectKeyIdentifier = hash",
            "authorityKeyIdentifier = keyid:always,issuer:always",
            "basicConstraints = critical, CA:FALSE",
            "keyUsage = critical, digitalSignature, keyEncipherment",
            "extendedKeyUsage = clientAuth, serverAuth",
        ])

        ax835_csr_no_san = _make_csr_b64("AP-SERIAL-001", self.dev_rekey)

        # 1. Explicit strict_mtls = true (direct CAhandler): CSR without SAN + profile with SAN -> rejected, no cert persisted
        before_files = set(os.listdir(self.cert_save_dir))
        strict_cfg = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, with_openssl_ca=True)
        with CAhandler(strict_cfg, logging.getLogger("test_est")) as h:
            h.openssl_conf = profile_with_san
            err1, cert1, _ = h.enroll(ax835_csr_no_san)
            self.assertIn("Unauthorized profile subjectAltName", err1)
            self.assertIsNone(cert1)
        self.assertEqual(before_files, set(os.listdir(self.cert_save_dir)))

        # 2. strict_mtls omitted: CSR without SAN + profile with SAN -> rejected, no cert persisted
        omitted_cfg = self._write_cfg(None, self.birth_trust_path, self.op_trust_path, with_openssl_ca=True)
        with CAhandler(omitted_cfg, logging.getLogger("test_est")) as h:
            h.openssl_conf = profile_with_san
            err2, cert2, _ = h.enroll(ax835_csr_no_san)
            self.assertIn("Unauthorized profile subjectAltName", err2)
            self.assertIsNone(cert2)
        self.assertEqual(before_files, set(os.listdir(self.cert_save_dir)))

        # 3. Actual HTTPS EST enrollment in strict mode with profile-only SAN -> rejected (500), no cert persisted
        https_san_cfg = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, with_openssl_ca=True)
        with open(https_san_cfg, "a", encoding="utf-8") as f:
            f.write("openssl_conf = {0}\n".format(profile_with_san))
        srv_san, _ = self._start_server(https_san_cfg, handler_cls=ESTSrvHandler)
        try:
            code_rej, _ = self._https_request(
                srv_san.server_address[1], "POST", "/.well-known/est/simpleenroll",
                self.birth_leaf1, self.dev_key_path, ax835_csr_no_san,
            )
            self.assertEqual(code_rej, 500)
            self.assertEqual(before_files, set(os.listdir(self.cert_save_dir)))
        finally:
            srv_san.shutdown()
            srv_san.server_close()

        # 4. Actual HTTPS EST enrollment in strict mode: normal AX-835 CSR without SAN + profile without SAN -> 200
        https_nosan_cfg = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, with_openssl_ca=True)
        with open(https_nosan_cfg, "a", encoding="utf-8") as f:
            f.write("openssl_conf = {0}\n".format(profile_without_san))
        srv_ok, _ = self._start_server(https_nosan_cfg, handler_cls=ESTSrvHandler)
        try:
            code_ok, body_ok = self._https_request(
                srv_ok.server_address[1], "POST", "/.well-known/est/simpleenroll",
                self.birth_leaf1, self.dev_key_path, ax835_csr_no_san,
            )
            self.assertEqual(code_ok, 200)
            issued = _p7_b64_to_certs(body_ok)[0]
            self.assertEqual(issued.subject, _name("AP-SERIAL-001"))
        finally:
            srv_ok.shutdown()
            srv_ok.server_close()

        # 5. Explicit legacy mode (strict_mtls = false): profile-only SAN still works
        legacy_cfg = self._write_cfg("false", with_openssl_ca=True)
        with CAhandler(legacy_cfg, logging.getLogger("test_est")) as h:
            h.openssl_conf = profile_with_san
            err_leg, cert_leg, _ = h.enroll(ax835_csr_no_san)
            self.assertIsNone(err_leg)
            parsed = x509.load_pem_x509_certificate(cert_leg.encode("utf-8"))
            san_ext = parsed.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            self.assertEqual(list(san_ext), [x509.DNSName("ap1.example.com")])

    # --- Revised F1 Decision: Shared Root, Identical CA, Same SPKI Renewal/Cross-Sign, Endpoint CRL ---

    def test_17_shared_root_and_identical_issuing_ca_e2e(self):
        now = datetime.datetime.utcnow()
        past = now - datetime.timedelta(days=10)
        future = now + datetime.timedelta(days=365)

        # B. Shared Root CA with distinct Issuing CAs (plus an unauthorized intermediate under same Root)
        shared_root_key = _gen_key()
        shared_root = _sign_cert("Shared Root CA", shared_root_key, _name("Shared Root CA"), shared_root_key, past, future, is_ca=True, key_usage=self.ca_ku)
        s_birth_int_key = _gen_key()
        s_birth_int = _sign_cert("Shared Root Birth Issuing CA", s_birth_int_key, shared_root.subject, shared_root_key, past, future, is_ca=True, key_usage=self.ca_ku)
        s_op_int_key = _gen_key()
        s_op_int = _sign_cert("Shared Root Operational Issuing CA", s_op_int_key, shared_root.subject, shared_root_key, past, future, is_ca=True, key_usage=self.ca_ku)
        s_unauth_int_key = _gen_key()
        s_unauth_int = _sign_cert("Shared Root Unauth Intermediate", s_unauth_int_key, shared_root.subject, shared_root_key, past, future, is_ca=True, key_usage=self.ca_ku)

        s_birth_leaf = _sign_cert("AP-SHARED-01", self.dev_key, s_birth_int.subject, s_birth_int_key, past, future, key_usage=self.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
        s_op_leaf = _sign_cert("AP-SHARED-01", self.dev_key, s_op_int.subject, s_op_int_key, past, future, key_usage=self.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
        s_unauth_leaf = _sign_cert("AP-SHARED-01", self.dev_key, s_unauth_int.subject, s_unauth_int_key, past, future, key_usage=self.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])

        d = self.tmpdir.name
        sb_trust = os.path.join(d, "shared_root_birth_trust.pem")
        so_trust = os.path.join(d, "shared_root_op_trust.pem")
        so_key = os.path.join(d, "shared_op_int.key.pem")
        so_cert = os.path.join(d, "shared_op_int.crt.pem")
        so_crl = os.path.join(d, "shared_op_int.crl.pem")
        sr_cert = os.path.join(d, "shared_root.crt.pem")
        with open(sb_trust, "w", encoding="utf-8") as f:
            f.write(_to_pem(shared_root) + _to_pem(s_birth_int))
        with open(so_trust, "w", encoding="utf-8") as f:
            f.write(_to_pem(shared_root) + _to_pem(s_op_int))
        with open(so_key, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(s_op_int_key))
        with open(so_cert, "w", encoding="utf-8") as f:
            f.write(_to_pem(s_op_int))
        with open(sr_cert, "w", encoding="utf-8") as f:
            f.write(_to_pem(shared_root))
        so_crl_obj = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(s_op_int.subject)
            .last_update(past)
            .next_update(future)
            .sign(s_op_int_key, hashes.SHA256())
        )
        with open(so_crl, "wb") as f:
            f.write(so_crl_obj.public_bytes(serialization.Encoding.PEM))

        cfg_shared_root = self._write_cfg("true", sb_trust, so_trust, include_cahandler=False)
        with open(cfg_shared_root, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_key = {0}\n"
                "issuing_ca_cert = {1}\n"
                "issuing_ca_crl = {2}\n"
                "ca_cert_chain_list = [\"{3}\"]\n"
                "cert_validity_days = 365\n"
                "cert_save_path = {4}\n".format(so_key, so_cert, so_crl, sr_cert, self.cert_save_dir)
            )
        srv_sr, _ = self._start_server(cfg_shared_root, handler_cls=ESTSrvHandler)
        try:
            port = srv_sr.server_address[1]
            csr = _make_csr_b64("AP-SHARED-01", self.dev_rekey)
            # Legitimate flows succeed
            c1, _ = self._https_request(port, "POST", "/.well-known/est/simpleenroll", s_birth_leaf, self.dev_key_path, csr)
            self.assertEqual(c1, 200)
            c2, _ = self._https_request(port, "POST", "/.well-known/est/simplereenroll", s_op_leaf, self.dev_key_path, csr)
            self.assertEqual(c2, 200)
            c3, _ = self._https_request(port, "GET", "/.well-known/est/cacerts", s_op_leaf, self.dev_key_path)
            self.assertEqual(c3, 200)

            # Role separation still enforced by issuing CA fingerprint; rejected requests never invoke enroll()
            with patch("examples.ca_handler.openssl_ca_handler.CAhandler.enroll") as mock_enroll:
                self.assertEqual(self._https_request(port, "POST", "/.well-known/est/simplereenroll", s_birth_leaf, self.dev_key_path, csr)[0], 401)
                self.assertEqual(self._https_request(port, "GET", "/.well-known/est/cacerts", s_birth_leaf, self.dev_key_path)[0], 401)
                self.assertEqual(self._https_request(port, "POST", "/.well-known/est/simpleenroll", s_op_leaf, self.dev_key_path, csr)[0], 401)
                with self.assertRaises((ssl.SSLError, ConnectionResetError, BrokenPipeError, EOFError, IndexError)):
                    self._https_request(port, "POST", "/.well-known/est/simpleenroll", s_unauth_leaf, self.dev_key_path, csr, extra_chain=[s_unauth_int])
                mock_enroll.assert_not_called()
        finally:
            srv_sr.shutdown()
            srv_sr.server_close()

        # C. Identical Issuing CA certificate in both trust bundles
        cfg_identical = self._write_cfg("true", so_trust, so_trust, include_cahandler=False)
        with open(cfg_identical, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_key = {0}\n"
                "issuing_ca_cert = {1}\n"
                "issuing_ca_crl = {2}\n"
                "ca_cert_chain_list = [\"{3}\"]\n"
                "cert_validity_days = 365\n"
                "cert_save_path = {4}\n".format(so_key, so_cert, so_crl, sr_cert, self.cert_save_dir)
            )
        srv_id, _ = self._start_server(cfg_identical, handler_cls=ESTSrvHandler)
        try:
            port_id = srv_id.server_address[1]
            csr = _make_csr_b64("AP-SHARED-01", self.dev_rekey)
            self.assertEqual(self._https_request(port_id, "POST", "/.well-known/est/simpleenroll", s_op_leaf, self.dev_key_path, csr)[0], 200)
            self.assertEqual(self._https_request(port_id, "POST", "/.well-known/est/simplereenroll", s_op_leaf, self.dev_key_path, csr)[0], 200)
            self.assertEqual(self._https_request(port_id, "GET", "/.well-known/est/cacerts", s_op_leaf, self.dev_key_path)[0], 200)
        finally:
            srv_id.shutdown()
            srv_id.server_close()

    def test_18_ca_renewal_cross_signed_same_spki(self):
        now = datetime.datetime.utcnow()
        past = now - datetime.timedelta(days=10)
        future = now + datetime.timedelta(days=365)

        # Two distinct Root CAs for genuine cross-signing
        root1_key = _gen_key()
        root1_cert = _sign_cert("CrossSign Root CA 1", root1_key, _name("CrossSign Root CA 1"), root1_key, past, future, is_ca=True, key_usage=self.ca_ku)
        root2_key = _gen_key()
        root2_cert = _sign_cert("CrossSign Root CA 2", root2_key, _name("CrossSign Root CA 2"), root2_key, past, future, is_ca=True, key_usage=self.ca_ku)

        # Two distinct Issuing CA certs sharing the SAME private/public key, cross-signed by Root 1 and Root 2
        shared_int_key = _gen_key()
        int_v1 = _sign_cert("Renewed Issuing CA", shared_int_key, root1_cert.subject, root1_key, past, future, is_ca=True, key_usage=self.ca_ku, serial=101)
        int_v2 = _sign_cert("Renewed Issuing CA", shared_int_key, root2_cert.subject, root2_key, now - datetime.timedelta(days=1), now + datetime.timedelta(days=730), is_ca=True, key_usage=self.ca_ku, serial=202)
        int_unauth = _sign_cert("Unauth SameKey CA", shared_int_key, root1_cert.subject, root1_key, past, future, is_ca=True, key_usage=self.ca_ku, serial=303)

        leaf = _sign_cert("AP-RENEW-01", self.dev_key, int_v1.subject, shared_int_key, past, future, key_usage=self.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH], serial=55501)
        leaf_revoked = _sign_cert("AP-RENEW-REV", self.dev_key, int_v1.subject, shared_int_key, past, future, key_usage=self.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH], serial=55502)
        leaf_bad_eku = _sign_cert("AP-RENEW-EKU", self.dev_key, int_v1.subject, shared_int_key, past, future, key_usage=self.leaf_ku, eku=[ExtendedKeyUsageOID.SERVER_AUTH], serial=55503)

        d = self.tmpdir.name
        tb_v1_path = os.path.join(d, "tb_v1.pem")
        tb_v2_path = os.path.join(d, "tb_v2.pem")
        tb_unauth_key_path = os.path.join(d, "tb_unauth_diff_subj.pem")
        tb_v2_crl_path = os.path.join(d, "tb_v2_crl.pem")
        int_v2_cert_path = os.path.join(d, "int_v2.crt.pem")
        shared_int_key_path = os.path.join(d, "shared_int.key.pem")
        root2_cert_path = os.path.join(d, "root2.crt.pem")

        with open(tb_v1_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(root1_cert) + _to_pem(int_v1))
        with open(tb_v2_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(root2_cert) + _to_pem(int_v2))
        with open(tb_unauth_key_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(root1_cert) + _to_pem(int_unauth))
        with open(int_v2_cert_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(int_v2))
        with open(shared_int_key_path, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(shared_int_key))
        with open(root2_cert_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(root2_cert))

        crl_v2 = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(int_v2.subject)
            .last_update(past)
            .next_update(future)
            .add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(55502).revocation_date(past).build())
            .sign(shared_int_key, hashes.SHA256())
        )
        with open(tb_v2_crl_path, "wb") as f:
            f.write(crl_v2.public_bytes(serialization.Encoding.PEM))

        tb_v1 = TrustBundle.from_pem_file(tb_v1_path)
        tb_v2 = TrustBundle.from_pem_file(tb_v2_path, crl_path=tb_v2_crl_path)
        tb_unauth = TrustBundle.from_pem_file(tb_unauth_key_path)

        # 1. Shared SPKI with different/unauthorized Issuing CA cert -> rejected
        ok_unauth, _ = verify_client_cert_chain(X509CertChain([TlsliteX509().parse(_to_pem(leaf))]), tb_unauth)
        self.assertFalse(ok_unauth)

        # 2. Client presents [leaf, int_v1] when ONLY int_v2 (under root2) is authorized -> succeeds via authorized path!
        ok_shadowed, _ = verify_client_cert_chain(
            X509CertChain([TlsliteX509().parse(_to_pem(leaf)), TlsliteX509().parse(_to_pem(int_v1))]),
            tb_v2,
        )
        self.assertTrue(ok_shadowed)

        # 3. Alternate intermediate ordering ([leaf, int_unauth, int_v2] and [leaf, int_v1, int_v2]) -> succeeds
        for extra in [[int_unauth, int_v2], [int_v2, int_v1]]:
            ok_alt, _ = verify_client_cert_chain(
                X509CertChain([TlsliteX509().parse(_to_pem(leaf))] + [TlsliteX509().parse(_to_pem(c)) for c in extra]),
                tb_v2,
            )
            self.assertTrue(ok_alt)

        # 4. Incompatible AKI, wrong EKU, and CRL revocation -> rejected
        leaf_with_aki = (
            x509.CertificateBuilder()
            .subject_name(_name("AP-RENEW-AKI"))
            .issuer_name(int_v1.subject)
            .public_key(self.dev_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(past)
            .not_valid_after(future)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(self.leaf_ku, critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier(key_identifier=b"\x01" * 20, authority_cert_issuer=None, authority_cert_serial_number=None), critical=False)
            .sign(shared_int_key, hashes.SHA256())
        )
        self.assertFalse(verify_client_cert_chain(X509CertChain([TlsliteX509().parse(_to_pem(leaf_with_aki))]), tb_v1)[0])
        self.assertFalse(verify_client_cert_chain(X509CertChain([TlsliteX509().parse(_to_pem(leaf_bad_eku))]), tb_v2)[0])
        self.assertFalse(verify_client_cert_chain(X509CertChain([TlsliteX509().parse(_to_pem(leaf_revoked)), TlsliteX509().parse(_to_pem(int_v1))]), tb_v2)[0])

        # 5. Strict-mode server startup & real HTTPS /simpleenroll, /simplereenroll, /cacerts with cross-signed CAs
        cfg_cross = self._write_cfg("true", tb_v1_path, tb_v2_path, include_cahandler=False)
        with open(cfg_cross, "r", encoding="utf-8") as f:
            raw = f.read()
        raw = raw.replace(
            "operational_trust_file = {0}\n".format(tb_v2_path),
            "operational_trust_file = {0}\noperational_crl_file = {1}\n".format(tb_v2_path, tb_v2_crl_path),
            1,
        )
        with open(cfg_cross, "w", encoding="utf-8") as f:
            f.write(raw)
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_key = {0}\n"
                "issuing_ca_cert = {1}\n"
                "issuing_ca_crl = {2}\n"
                "ca_cert_chain_list = [\"{3}\"]\n"
                "cert_validity_days = 365\n"
                "cert_save_path = {4}\n".format(shared_int_key_path, int_v2_cert_path, tb_v2_crl_path, root2_cert_path, self.cert_save_dir)
            )
        srv, _ = self._start_server(cfg_cross, handler_cls=ESTSrvHandler)
        try:
            port = srv.server_address[1]
            csr = _make_csr_b64("AP-RENEW-01", self.dev_rekey)
            # Client presents leaf + int_v1 (older cert); /simpleenroll (tb_v1), /simplereenroll (tb_v2), /cacerts (tb_v2) all succeed!
            self.assertEqual(self._https_request(port, "POST", "/.well-known/est/simpleenroll", leaf, self.dev_key_path, csr, extra_chain=[int_v1])[0], 200)
            self.assertEqual(self._https_request(port, "POST", "/.well-known/est/simplereenroll", leaf, self.dev_key_path, csr, extra_chain=[int_v1])[0], 200)
            self.assertEqual(self._https_request(port, "GET", "/.well-known/est/cacerts", leaf, self.dev_key_path, extra_chain=[int_v1])[0], 200)

            # Rejected requests (revoked on operational, bad EKU, mismatched AKI) never invoke enroll()
            with patch("examples.ca_handler.openssl_ca_handler.CAhandler.enroll") as mock_enroll:
                self.assertEqual(
                    self._https_request(port, "POST", "/.well-known/est/simplereenroll", leaf_revoked, self.dev_key_path, _make_csr_b64("AP-RENEW-REV", self.dev_rekey), extra_chain=[int_v1])[0],
                    401,
                )
                with self.assertRaises((ssl.SSLError, ConnectionResetError, BrokenPipeError, EOFError, IndexError)):
                    self._https_request(port, "POST", "/.well-known/est/simpleenroll", leaf_bad_eku, self.dev_key_path, _make_csr_b64("AP-RENEW-EKU", self.dev_rekey))
                with self.assertRaises((ssl.SSLError, ConnectionResetError, BrokenPipeError, EOFError, IndexError)):
                    self._https_request(port, "POST", "/.well-known/est/simpleenroll", leaf_with_aki, self.dev_key_path, _make_csr_b64("AP-RENEW-AKI", self.dev_rekey))
                mock_enroll.assert_not_called()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_19_overlapping_trust_bundles_with_distinct_crl_policies(self):
        now = datetime.datetime.utcnow()
        past = now - datetime.timedelta(days=10)
        future = now + datetime.timedelta(days=365)

        root_key = _gen_key()
        root_cert = _sign_cert("Overlap CRL Root", root_key, _name("Overlap CRL Root"), root_key, past, future, is_ca=True, key_usage=self.ca_ku)
        int_key = _gen_key()
        int_cert = _sign_cert("Overlap CRL Issuing", int_key, root_cert.subject, root_key, past, future, is_ca=True, key_usage=self.ca_ku)
        leaf_rev = _sign_cert("AP-CRL-01", self.dev_key, int_cert.subject, int_key, past, future, key_usage=self.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH], serial=77777)

        d = self.tmpdir.name
        trust_path = os.path.join(d, "overlap_crl_trust.pem")
        op_crl_path = os.path.join(d, "overlap_op_crl.pem")
        int_key_path = os.path.join(d, "overlap_int.key.pem")
        int_cert_path = os.path.join(d, "overlap_int.crt.pem")
        root_cert_path = os.path.join(d, "overlap_root.crt.pem")

        with open(trust_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(root_cert) + _to_pem(int_cert))
        with open(int_key_path, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(int_key))
        with open(int_cert_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(int_cert))
        with open(root_cert_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(root_cert))

        op_crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(int_cert.subject)
            .last_update(past)
            .next_update(future)
            .add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(77777).revocation_date(past).build())
            .sign(int_key, hashes.SHA256())
        )
        with open(op_crl_path, "wb") as f:
            f.write(op_crl.public_bytes(serialization.Encoding.PEM))

        # Birth has no CRL; Operational revokes serial 77777
        cfg = self._write_cfg("true", trust_path, trust_path, include_cahandler=False)
        with open(cfg, "a", encoding="utf-8") as f:
            f.write("operational_crl_file = {0}\n".format(op_crl_path))
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_key = {0}\n"
                "issuing_ca_cert = {1}\n"
                "issuing_ca_crl = {2}\n"
                "ca_cert_chain_list = [\"{3}\"]\n"
                "cert_validity_days = 365\n"
                "cert_save_path = {4}\n".format(int_key_path, int_cert_path, op_crl_path, root_cert_path, self.cert_save_dir)
            )

        srv, _ = self._start_server(cfg, handler_cls=ESTSrvHandler)
        try:
            port = srv.server_address[1]
            csr = _make_csr_b64("AP-CRL-01", self.dev_rekey)
            # Handshake succeeds via birth_trust and /simpleenroll succeeds
            self.assertEqual(self._https_request(port, "POST", "/.well-known/est/simpleenroll", leaf_rev, self.dev_key_path, csr)[0], 200)
            # Operational endpoints reject the revoked cert and never invoke enroll()
            with patch("examples.ca_handler.openssl_ca_handler.CAhandler.enroll") as mock_enroll:
                self.assertEqual(self._https_request(port, "POST", "/.well-known/est/simplereenroll", leaf_rev, self.dev_key_path, csr)[0], 401)
                self.assertEqual(self._https_request(port, "GET", "/.well-known/est/cacerts", leaf_rev, self.dev_key_path)[0], 401)
                mock_enroll.assert_not_called()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_20_same_root_renewal_equivalent_roots_and_multilevel_ca(self):
        now = datetime.datetime.utcnow()
        past = now - datetime.timedelta(days=10)
        future = now + datetime.timedelta(days=365)
        d = self.tmpdir.name

        # 1. Same-root issuing CA renewal using the same key
        same_root_key = _gen_key()
        same_root = _sign_cert("SameRoot Renewal Root", same_root_key, _name("SameRoot Renewal Root"), same_root_key, past, future, is_ca=True, key_usage=self.ca_ku)
        shared_key = _gen_key()
        same_int_v1 = _sign_cert("SameRoot Issuing CA", shared_key, same_root.subject, same_root_key, past, future, is_ca=True, key_usage=self.ca_ku, serial=111)
        same_int_v2 = _sign_cert("SameRoot Issuing CA", shared_key, same_root.subject, same_root_key, now - datetime.timedelta(days=1), now + datetime.timedelta(days=730), is_ca=True, key_usage=self.ca_ku, serial=222)
        same_leaf = _sign_cert("AP-SAMEROOT-01", self.dev_key, same_int_v1.subject, shared_key, past, future, key_usage=self.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])

        sr_tb_path = os.path.join(d, "same_root_v2_tb.pem")
        with open(sr_tb_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(same_root) + _to_pem(same_int_v2))
        sr_tb = TrustBundle.from_pem_file(sr_tb_path)
        self.assertTrue(
            verify_client_cert_chain(
                X509CertChain([TlsliteX509().parse(_to_pem(same_leaf)), TlsliteX509().parse(_to_pem(same_int_v1))]),
                sr_tb,
            )[0]
        )

        # 2. Multiple equivalent Root CA certificates (same Subject, different keys; Root v1 listed first, Issuing CA signed by Root v2)
        eq_root1_key = _gen_key()
        eq_root1 = _sign_cert("Equivalent Root CA", eq_root1_key, _name("Equivalent Root CA"), eq_root1_key, past, future, is_ca=True, key_usage=self.ca_ku, serial=1)
        eq_root2_key = _gen_key()
        eq_root2 = _sign_cert("Equivalent Root CA", eq_root2_key, _name("Equivalent Root CA"), eq_root2_key, past, future, is_ca=True, key_usage=self.ca_ku, serial=2)
        eq_int_key = _gen_key()
        eq_int = _sign_cert("Equivalent Issuing CA", eq_int_key, eq_root2.subject, eq_root2_key, past, future, is_ca=True, key_usage=self.ca_ku)
        eq_leaf = _sign_cert("AP-EQROOT-01", self.dev_key, eq_int.subject, eq_int_key, past, future, key_usage=self.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])

        eq_tb_path = os.path.join(d, "eq_roots_tb.pem")
        with open(eq_tb_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(eq_root1) + _to_pem(eq_root2) + _to_pem(eq_int))
        eq_tb = TrustBundle.from_pem_file(eq_tb_path)
        self.assertTrue(verify_client_cert_chain(X509CertChain([TlsliteX509().parse(_to_pem(eq_leaf))]), eq_tb)[0])

        # 3. Multi-level CA hierarchy (Root -> Policy CA -> Renewed Issuing CA v2 -> Leaf) when client sends older Issuing CA v1
        ml_root_key = _gen_key()
        ml_root = _sign_cert("MultiLevel Root CA", ml_root_key, _name("MultiLevel Root CA"), ml_root_key, past, future, is_ca=True, key_usage=self.ca_ku)
        ml_policy_key = _gen_key()
        ml_policy = _sign_cert("MultiLevel Policy CA", ml_policy_key, ml_root.subject, ml_root_key, past, future, is_ca=True, key_usage=self.ca_ku)
        ml_int_key = _gen_key()
        ml_int_v1 = _sign_cert("MultiLevel Issuing CA", ml_int_key, ml_policy.subject, ml_policy_key, past, future, is_ca=True, key_usage=self.ca_ku, serial=1001)
        ml_int_v2 = _sign_cert("MultiLevel Issuing CA", ml_int_key, ml_policy.subject, ml_policy_key, now - datetime.timedelta(days=1), now + datetime.timedelta(days=730), is_ca=True, key_usage=self.ca_ku, serial=2002)
        ml_leaf = _sign_cert("AP-MULTILEVEL-01", self.dev_key, ml_int_v1.subject, ml_int_key, past, future, key_usage=self.leaf_ku, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])

        ml_tb_path = os.path.join(d, "multilevel_tb.pem")
        with open(ml_tb_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(ml_root) + _to_pem(ml_policy) + _to_pem(ml_int_v2))
        ml_tb = TrustBundle.from_pem_file(ml_tb_path)
        self.assertTrue(
            verify_client_cert_chain(
                X509CertChain([TlsliteX509().parse(_to_pem(ml_leaf)), TlsliteX509().parse(_to_pem(ml_int_v1))]),
                ml_tb,
            )[0]
        )

    def test_21_operational_signing_ca_equivalent_roots_and_ordering(self):
        from est_proxy.mtls import validate_operational_signing_ca

        now = datetime.datetime.utcnow()
        past = now - datetime.timedelta(days=10)
        future = now + datetime.timedelta(days=365)
        d = self.tmpdir.name

        eq_root1_key = _gen_key()
        eq_root1 = _sign_cert("SameSubj Root", eq_root1_key, _name("SameSubj Root"), eq_root1_key, past, future, is_ca=True, key_usage=self.ca_ku, serial=11)
        eq_root2_key = _gen_key()
        eq_root2 = _sign_cert("SameSubj Root", eq_root2_key, _name("SameSubj Root"), eq_root2_key, past, future, is_ca=True, key_usage=self.ca_ku, serial=22)
        eq_root3_key = _gen_key()
        eq_root3 = _sign_cert("SameSubj Root", eq_root3_key, _name("SameSubj Root"), eq_root3_key, past, future, is_ca=True, key_usage=self.ca_ku, serial=33)

        op_int_key = _gen_key()
        op_int = _sign_cert("SameSubj Issuing", op_int_key, eq_root2.subject, eq_root2_key, past, future, is_ca=True, key_usage=self.ca_ku)
        unauth_int_key = _gen_key()
        unauth_int = _sign_cert("SameSubj Unauth Issuing", unauth_int_key, eq_root3.subject, eq_root3_key, past, future, is_ca=True, key_usage=self.ca_ku)

        op_int_cert_path = os.path.join(d, "eq_op_int.crt.pem")
        op_int_key_path = os.path.join(d, "eq_op_int.key.pem")
        op_int_crl_path = os.path.join(d, "eq_op_int.crl.pem")
        eq_root2_path = os.path.join(d, "eq_root2.crt.pem")
        unauth_int_cert_path = os.path.join(d, "eq_unauth_int.crt.pem")
        unauth_int_key_path = os.path.join(d, "eq_unauth_int.key.pem")

        with open(op_int_cert_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(op_int))
        with open(op_int_key_path, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(op_int_key))
        with open(eq_root2_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(eq_root2))
        with open(unauth_int_cert_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(unauth_int))
        with open(unauth_int_key_path, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(unauth_int_key))
        op_crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(op_int.subject)
            .last_update(past)
            .next_update(future)
            .sign(op_int_key, hashes.SHA256())
        )
        with open(op_int_crl_path, "wb") as f:
            f.write(op_crl.public_bytes(serialization.Encoding.PEM))

        for order_label, root_pem in [
            ("root1_then_root2", _to_pem(eq_root1) + _to_pem(eq_root2)),
            ("root2_then_root1", _to_pem(eq_root2) + _to_pem(eq_root1)),
        ]:
            with self.subTest(order=order_label):
                tb_path = os.path.join(d, "eq_op_tb_{0}.pem".format(order_label))
                with open(tb_path, "w", encoding="utf-8") as f:
                    f.write(root_pem + _to_pem(op_int))
                tb = TrustBundle.from_pem_file(tb_path)
                validate_operational_signing_ca(op_int_cert_path, tb, signing_key_path=op_int_key_path)

                # Unauthorized signing CA (signed by eq_root3) rejected
                with self.assertRaises(ValueError):
                    validate_operational_signing_ca(unauth_int_cert_path, tb, signing_key_path=unauth_int_key_path)

                # Strict-mode server startup + real HTTPS /simpleenroll, /simplereenroll, /cacerts
                cfg = self._write_cfg("true", self.birth_trust_path, tb_path, include_cahandler=False)
                with open(cfg, "a", encoding="utf-8") as f:
                    f.write(
                        "[CAhandler]\n"
                        "handler_file = examples.ca_handler.openssl_ca_handler\n"
                        "issuing_ca_key = {0}\n"
                        "issuing_ca_cert = {1}\n"
                        "issuing_ca_crl = {2}\n"
                        "ca_cert_chain_list = [\"{3}\"]\n"
                        "cert_validity_days = 365\n"
                        "cert_save_path = {4}\n".format(op_int_key_path, op_int_cert_path, op_int_crl_path, eq_root2_path, self.cert_save_dir)
                    )
                srv, _ = self._start_server(cfg, handler_cls=ESTSrvHandler)
                try:
                    port = srv.server_address[1]
                    csr = _make_csr_b64("AP-SERIAL-001", self.dev_rekey)
                    c1, b1 = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, csr)
                    self.assertEqual(c1, 200)
                    issued_op = _p7_b64_to_certs(b1)[0]
                    self.assertEqual(issued_op.issuer, op_int.subject)
                    c2, _ = self._https_request(port, "POST", "/.well-known/est/simplereenroll", issued_op, self.rekey_path, _make_csr_b64("AP-SERIAL-001", _gen_key()))
                    self.assertEqual(c2, 200)
                    c3, _ = self._https_request(port, "GET", "/.well-known/est/cacerts", issued_op, self.rekey_path)
                    self.assertEqual(c3, 200)
                finally:
                    srv.shutdown()
                    srv.server_close()

    def test_22_f3_signing_hierarchy_validity_and_expiry_capping(self):
        """F3: Enforce signing hierarchy validity, notAfter capping, expiry warnings, and fail-closed on expiry."""
        base_now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        now_ref = [base_now]
        ca_ku = x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        )
        leaf_ku = x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False,
        )

        # Build a separate Operational CA hierarchy with controlled lifetimes:
        # Root: valid [base_now - 10d, base_now + 60d]
        # Intermediate (signer): valid [base_now - 10d, base_now + 100d] (root expires earlier!)
        # Also a second approved Operational CA hierarchy (valid 3650d) for reenroll client auth
        root_key = _gen_key()
        root_cert = _sign_cert(
            "F3-Op-Root", root_key, _name("F3-Op-Root"), root_key,
            base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=60),
            is_ca=True, key_usage=ca_ku,
        )
        signer_key = _gen_key()
        signer_cert = _sign_cert(
            "F3-Op-Signer", signer_key, root_cert.subject, root_key,
            base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=100),
            is_ca=True, key_usage=ca_ku,
        )
        alt_root_key = _gen_key()
        alt_root_cert = _sign_cert(
            "F3-Alt-Root", alt_root_key, _name("F3-Alt-Root"), alt_root_key,
            base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=3650),
            is_ca=True, key_usage=ca_ku,
        )
        alt_int_key = _gen_key()
        alt_int_cert = _sign_cert(
            "F3-Alt-Int", alt_int_key, alt_root_cert.subject, alt_root_key,
            base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=3650),
            is_ca=True, key_usage=ca_ku,
        )
        alt_op_leaf = _sign_cert(
            "AP-SERIAL-001", self.dev_key, alt_int_cert.subject, alt_int_key,
            base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=3650),
            is_ca=False, key_usage=leaf_ku,
            eku=[ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH],
        )

        f3_dir = os.path.join(self.tmpdir.name, "f3")
        os.makedirs(f3_dir, exist_ok=True)
        root_path = os.path.join(f3_dir, "root.pem")
        signer_cert_path = os.path.join(f3_dir, "signer.pem")
        signer_key_path = os.path.join(f3_dir, "signer.key.pem")
        signer_crl_path = os.path.join(f3_dir, "signer.crl.pem")
        op_trust_f3 = os.path.join(f3_dir, "op-trust.pem")
        save_dir_f3 = os.path.join(f3_dir, "issued")
        os.makedirs(save_dir_f3, exist_ok=True)

        with open(root_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(root_cert))
        with open(signer_cert_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(signer_cert))
        with open(signer_key_path, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(signer_key))
        crl_obj = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(signer_cert.subject)
            .last_update(base_now - datetime.timedelta(days=1))
            .next_update(base_now + datetime.timedelta(days=365))
            .sign(signer_key, hashes.SHA256())
        )
        with open(signer_crl_path, "wb") as f:
            f.write(crl_obj.public_bytes(serialization.Encoding.PEM))
        with open(op_trust_f3, "w", encoding="utf-8") as f:
            f.write(
                _to_pem(root_cert)
                + _to_pem(signer_cert)
                + _to_pem(alt_root_cert)
                + _to_pem(alt_int_cert)
            )

        cfg = self._write_cfg("true", self.birth_trust_path, op_trust_f3, include_cahandler=False)
        with open(cfg, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_key = {0}\n"
                "issuing_ca_cert = {1}\n"
                "issuing_ca_crl = {2}\n"
                "ca_cert_chain_list = [\"{3}\"]\n"
                "cert_validity_days = 365\n"
                "cert_save_path = {4}\n"
                "save_cert_as_hex = true\n".format(
                    signer_key_path, signer_cert_path, signer_crl_path, root_path, save_dir_f3
                )
            )

        with patch("est_proxy.mtls._utc_now", side_effect=lambda: now_ref[0]):
            srv, _ = self._start_server(cfg, handler_cls=ESTSrvHandler)
            try:
                port = srv.server_address[1]
                # 1. Normal issuance at base_now: configured 365d is capped by root's 60d notAfter
                csr1 = _make_csr_b64("AP-SERIAL-001", self.dev_rekey)
                c1, b1 = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, csr1)
                self.assertEqual(c1, 200)
                issued1 = _p7_b64_to_certs(b1)[0]
                self.assertEqual(
                    issued1.not_valid_after.replace(tzinfo=datetime.timezone.utc),
                    root_cert.not_valid_after.replace(tzinfo=datetime.timezone.utc),
                )

                # 2. Advance clock to +40d (within 30d of root expiry at +60d): logs expiry warning and still issues
                now_ref[0] = base_now + datetime.timedelta(days=40)
                with self.assertLogs(srv.logger, level="WARNING") as warn_logs:
                    c2, b2 = self._https_request(port, "POST", "/.well-known/est/simplereenroll", alt_op_leaf, self.dev_key_path, csr1)
                self.assertEqual(c2, 200)
                self.assertTrue(any("expires soon" in msg for msg in warn_logs.output))

                # 3. Advance clock to +65d: Root CA is now expired (even though signer_cert is valid to +100d).
                # Both /simpleenroll (valid birth cert) and /simplereenroll (valid alt operational cert) must fail HTTP 500
                # without signing or persisting any certificate, and must NOT switch to alt_int_cert.
                now_ref[0] = base_now + datetime.timedelta(days=65)
                before_files = set(os.listdir(save_dir_f3))
                with patch("OpenSSL.crypto.X509.sign") as mock_sign:
                    c3, _ = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, csr1)
                    self.assertEqual(c3, 500)
                    c4, _ = self._https_request(port, "POST", "/.well-known/est/simplereenroll", alt_op_leaf, self.dev_key_path, csr1)
                    self.assertEqual(c4, 500)
                    mock_sign.assert_not_called()
                self.assertEqual(set(os.listdir(save_dir_f3)), before_files)
            finally:
                srv.shutdown()
                srv.server_close()

            # 4. When sufficient CA lifetime remains (cert_validity_days=30 < 60d), configured validity is preserved
            now_ref[0] = base_now
            cfg_short = self._write_cfg("true", self.birth_trust_path, op_trust_f3, include_cahandler=False)
            with open(cfg_short, "a", encoding="utf-8") as f:
                f.write(
                    "[CAhandler]\n"
                    "handler_file = examples.ca_handler.openssl_ca_handler\n"
                    "issuing_ca_key = {0}\n"
                    "issuing_ca_cert = {1}\n"
                    "issuing_ca_crl = {2}\n"
                    "ca_cert_chain_list = [\"{3}\"]\n"
                    "cert_validity_days = 30\n"
                    "cert_save_path = {4}\n".format(
                        signer_key_path, signer_cert_path, signer_crl_path, root_path, save_dir_f3
                    )
                )
            srv_short, _ = self._start_server(cfg_short, handler_cls=ESTSrvHandler)
            try:
                c5, b5 = self._https_request(
                    srv_short.server_address[1],
                    "POST",
                    "/.well-known/est/simpleenroll",
                    self.birth_leaf1,
                    self.dev_key_path,
                    _make_csr_b64("AP-SERIAL-001", self.dev_rekey),
                )
                self.assertEqual(c5, 200)
                issued_short = _p7_b64_to_certs(b5)[0]
                self.assertEqual(
                    issued_short.not_valid_after.replace(tzinfo=datetime.timezone.utc),
                    base_now + datetime.timedelta(days=30),
                )
            finally:
                srv_short.shutdown()
                srv_short.server_close()

            # 5. Not-yet-valid signing CA -> rejected at startup and during issuance
            future_signer_key = _gen_key()
            future_signer_cert = _sign_cert(
                "F3-Future-Signer", future_signer_key, alt_root_cert.subject, alt_root_key,
                base_now + datetime.timedelta(days=10), base_now + datetime.timedelta(days=100),
                is_ca=True, key_usage=ca_ku,
            )
            future_signer_path = os.path.join(f3_dir, "future_signer.pem")
            future_signer_key_path = os.path.join(f3_dir, "future_signer.key.pem")
            with open(future_signer_path, "w", encoding="utf-8") as f:
                f.write(_to_pem(future_signer_cert))
            with open(future_signer_key_path, "w", encoding="utf-8") as f:
                f.write(_key_to_pem(future_signer_key))
            with open(op_trust_f3, "ab") as f:
                f.write(future_signer_cert.public_bytes(serialization.Encoding.PEM))
            cfg_future = self._write_cfg("true", self.birth_trust_path, op_trust_f3, include_cahandler=False)
            with open(cfg_future, "a", encoding="utf-8") as f:
                f.write(
                    "[CAhandler]\n"
                    "handler_file = examples.ca_handler.openssl_ca_handler\n"
                    "issuing_ca_key = {0}\n"
                    "issuing_ca_cert = {1}\n"
                    "issuing_ca_crl = {2}\n"
                    "ca_cert_chain_list = [\"{3}\"]\n"
                    "cert_validity_days = 30\n"
                    "cert_save_path = {4}\n".format(
                        future_signer_key_path, future_signer_path, signer_crl_path, root_path, save_dir_f3
                    )
                )
            with self.assertRaises(ValueError):
                SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_future)

    def test_23_f4_cacerts_bundle_validation_and_e2e_verification(self):
        """F4: Validate /cacerts response bundle at startup, keep in memory, and verify issued cert against /cacerts."""
        f4_dir = os.path.join(self.tmpdir.name, "f4")
        os.makedirs(f4_dir, exist_ok=True)
        missing_chain = os.path.join(f4_dir, "does_not_exist.pem")
        empty_chain = os.path.join(f4_dir, "empty.pem")
        malformed_chain = os.path.join(f4_dir, "malformed.pem")
        leaf_as_chain = os.path.join(f4_dir, "leaf_chain.pem")
        unauth_root_chain = os.path.join(f4_dir, "unauth_root.pem")
        with open(empty_chain, "w", encoding="utf-8") as f:
            f.write("")
        with open(malformed_chain, "w", encoding="utf-8") as f:
            f.write("-----BEGIN CERTIFICATE-----\nnot-valid-base64\n-----END CERTIFICATE-----\n")
        with open(leaf_as_chain, "w", encoding="utf-8") as f:
            f.write(_to_pem(self.op_leaf1))
        now_f4 = datetime.datetime.now(datetime.timezone.utc)
        ca_ku_f4 = x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        )
        unauth_key = _gen_key()
        unauth_root = _sign_cert(
            "F4-Unauth-Root", unauth_key, _name("F4-Unauth-Root"), unauth_key,
            now_f4 - datetime.timedelta(days=1), now_f4 + datetime.timedelta(days=365),
            is_ca=True, key_usage=ca_ku_f4,
        )
        with open(unauth_root_chain, "w", encoding="utf-8") as f:
            f.write(_to_pem(unauth_root))

        # 1. Missing, empty, malformed, non-CA, and unauthorized chain files fail strict-mode startup
        for bad_chain in (missing_chain, empty_chain, malformed_chain, leaf_as_chain, unauth_root_chain):
            cfg_bad = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, include_cahandler=False)
            with open(cfg_bad, "a", encoding="utf-8") as f:
                f.write(
                    "[CAhandler]\n"
                    "handler_file = examples.ca_handler.openssl_ca_handler\n"
                    "issuing_ca_key = {0}\n"
                    "issuing_ca_cert = {1}\n"
                    "issuing_ca_crl = {2}\n"
                    "ca_cert_chain_list = [\"{3}\"]\n"
                    "cert_save_path = {4}\n".format(
                        self.op_int1_key_path, self.op_int1_cert_path, self.op_int1_crl_path, bad_chain, self.cert_save_dir
                    )
                )
            with self.assertRaises(ValueError):
                SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_bad)

        # 2. Incomplete response bundle (e.g. only another intermediate, missing required root in ca_cert_chain_list)
        # must fail startup even though root is present in operational_trust_file
        other_int_only = os.path.join(f4_dir, "other_int_only.pem")
        with open(other_int_only, "w", encoding="utf-8") as f:
            f.write(_to_pem(self.op_int2))
        cfg_incomplete = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, include_cahandler=False)
        with open(cfg_incomplete, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_key = {0}\n"
                "issuing_ca_cert = {1}\n"
                "issuing_ca_crl = {2}\n"
                "ca_cert_chain_list = [\"{3}\"]\n"
                "cert_save_path = {4}\n".format(
                    self.op_int1_key_path, self.op_int1_cert_path, self.op_int1_crl_path, other_int_only, self.cert_save_dir
                )
            )
        with self.assertRaises(ValueError):
            SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_incomplete)

        # 3. Multiple authorized Operational hierarchies in ca_cert_chain_list succeed,
        # deleting the chain file after startup does NOT break /cacerts (in-memory validated bundle),
        # and newly issued operational cert verifies against the returned /cacerts PKCS#7 bundle.
        copy_root1 = os.path.join(f4_dir, "copy_root1.pem")
        copy_op2 = os.path.join(f4_dir, "copy_op2.pem")
        with open(copy_root1, "wb") as f:
            f.write(self.op_v1_root.public_bytes(serialization.Encoding.PEM))
        with open(copy_op2, "wb") as f:
            f.write(
                self.op_int2.public_bytes(serialization.Encoding.PEM)
                + self.op_root2.public_bytes(serialization.Encoding.PEM)
            )
        cfg_multi = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, include_cahandler=False)
        with open(cfg_multi, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_key = {0}\n"
                "issuing_ca_cert = {1}\n"
                "issuing_ca_crl = {2}\n"
                "ca_cert_chain_list = [\"{3}\", \"{4}\"]\n"
                "cert_validity_days = 365\n"
                "cert_save_path = {5}\n".format(
                    self.op_int1_key_path, self.op_int1_cert_path, self.op_int1_crl_path, copy_root1, copy_op2, self.cert_save_dir
                )
            )
        srv, _ = self._start_server(cfg_multi, handler_cls=ESTSrvHandler)
        try:
            port = srv.server_address[1]
            # Delete chain files on disk after startup to prove /cacerts serves the in-memory validated bundle
            os.remove(copy_root1)
            os.remove(copy_op2)

            csr = _make_csr_b64("AP-SERIAL-001", self.dev_rekey)
            c_enr, b_enr = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, csr)
            self.assertEqual(c_enr, 200)
            issued_op = _p7_b64_to_certs(b_enr)[0]

            c_ca, b_ca = self._https_request(port, "GET", "/.well-known/est/cacerts", issued_op, self.rekey_path)
            self.assertEqual(c_ca, 200)
            returned_ca_certs = _p7_b64_to_certs(b_ca)
            self.assertGreaterEqual(len(returned_ca_certs), 4)

            # Verify the newly issued operational certificate cryptographically against the returned /cacerts bundle
            returned_roots = [ossl_crypto.X509.from_cryptography(c) for c in returned_ca_certs if c.subject == c.issuer]
            returned_ints = [ossl_crypto.X509.from_cryptography(c) for c in returned_ca_certs if c.subject != c.issuer]
            verify_store = ossl_crypto.X509Store()
            for r in returned_roots:
                verify_store.add_cert(r)
            ossl_crypto.X509StoreContext(
                verify_store, ossl_crypto.X509.from_cryptography(issued_op), chain=returned_ints
            ).verify_certificate()
        finally:
            srv.shutdown()
            srv.server_close()

        # 4. Standalone CAhandler without SecureServer cache fails closed (returns None -> HTTP 500) if chain file is removed
        import logging
        from examples.ca_handler.openssl_ca_handler import CAhandler
        with open(copy_root1, "wb") as f:
            f.write(self.op_v1_root.public_bytes(serialization.Encoding.PEM))
        with open(copy_op2, "wb") as f:
            f.write(
                self.op_int2.public_bytes(serialization.Encoding.PEM)
                + self.op_root2.public_bytes(serialization.Encoding.PEM)
            )
        with CAhandler(cfg_multi, logging.getLogger("test_f4")) as standalone_ca:
            os.remove(copy_root1)
            self.assertIsNone(standalone_ca.ca_certs_get())

    def test_24_f3_f4_hardening_edge_cases(self):
        """F3/F4: Issuing CA expiry, missing intermediate, unreadable/mixed-malformed PEM, runtime cfg tamper, missing context, and /cacerts-scoped capping."""
        import logging
        from est_proxy.mtls import TrustBundle, validate_cacerts_bundle, validate_signing_ca_objects, _PEM_CERT_RE
        from examples.ca_handler.openssl_ca_handler import CAhandler

        base_now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        now_ref = [base_now]
        ca_ku = x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        )
        f_dir = os.path.join(self.tmpdir.name, "f3_f4_hard")
        os.makedirs(f_dir, exist_ok=True)
        save_dir = os.path.join(f_dir, "issued")
        os.makedirs(save_dir, exist_ok=True)

        # 1. Mixed valid cert + malformed/unexpected PEM data rejected in TrustBundle & /cacerts
        mixed_pem = os.path.join(f_dir, "mixed.pem")
        with open(mixed_pem, "w", encoding="utf-8") as f:
            f.write(_to_pem(self.op_v1_root) + _to_pem(self.op_int1) + "\n-----BEGIN CERTIFICATE-----\ntruncated\n")
        with self.assertRaises(ValueError):
            TrustBundle.from_pem_file(mixed_pem)
        op_trust_loaded = TrustBundle.from_pem_file(self.op_trust_path)
        with self.assertRaises(ValueError):
            validate_cacerts_bundle(self.op_int1_cert_path, [mixed_pem], op_trust_loaded)

        # 2. Unreadable chain file fails strict-mode startup
        unreadable = os.path.join(f_dir, "unreadable.pem")
        with open(unreadable, "w", encoding="utf-8") as f:
            f.write(self.op_v1_root_pem)
        os.chmod(unreadable, 0o000)
        try:
            if os.geteuid() != 0:
                with self.assertRaises(ValueError):
                    validate_cacerts_bundle(self.op_int1_cert_path, [unreadable], op_trust_loaded)
        finally:
            os.chmod(unreadable, 0o600)

        # 3. 3-tier hierarchy with missing intermediate in ca_cert_chain_list fails startup
        r3_key = _gen_key()
        r3 = _sign_cert("F4-3Tier-Root", r3_key, _name("F4-3Tier-Root"), r3_key, base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=3650), is_ca=True, key_usage=ca_ku)
        p3_key = _gen_key()
        p3 = _sign_cert("F4-3Tier-Parent", p3_key, r3.subject, r3_key, base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=3650), is_ca=True, key_usage=ca_ku)
        i3_key = _gen_key()
        i3 = _sign_cert("F4-3Tier-Issuer", i3_key, p3.subject, p3_key, base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=3650), is_ca=True, key_usage=ca_ku)
        r3_path = os.path.join(f_dir, "r3.pem")
        i3_path = os.path.join(f_dir, "i3.pem")
        t3_path = os.path.join(f_dir, "t3.pem")
        with open(r3_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(r3))
        with open(i3_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(i3))
        with open(t3_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(r3) + _to_pem(p3) + _to_pem(i3))
        tb3 = TrustBundle.from_pem_file(t3_path)
        with self.assertRaises(ValueError):
            validate_cacerts_bundle(i3_path, [r3_path], tb3)

        # 4. Missing validation context in strict mode fails closed with the intended validation error
        strict_no_ctx = CAhandler(False, logging.getLogger("test_f3_f4"))
        strict_no_ctx.strict_mtls = True
        strict_no_ctx.issuer_dict["issuing_ca_cert"] = self.op_int1_cert_path
        strict_no_ctx.issuer_dict["issuing_ca_key"] = self.op_int1_key_path
        strict_no_ctx.issuer_dict["issuing_ca_crl"] = self.op_int1_crl_path
        strict_no_ctx.cert_save_path = save_dir
        strict_no_ctx.ca_cert_chain_list = [self.op_v1_root_path]
        self.assertIsNone(strict_no_ctx.ca_certs_get())
        err_no_ctx, cert_no_ctx, _ = strict_no_ctx.enroll(_make_csr_b64("AP-SERIAL-001", self.dev_rekey))
        self.assertIsNotNone(err_no_ctx)
        self.assertIn("Strict mTLS operational trust context is unavailable", err_no_ctx)
        self.assertIsNone(cert_no_ctx)

        # 4b. /cacerts built from exact signing_ca_ossl object (not re-read file) includes its fingerprint
        # and pathLenConstraint violation on ancestor intermediate is rejected before signing
        tampered_signer_file = os.path.join(f_dir, "tampered_signer.pem")
        with open(tampered_signer_file, "w", encoding="utf-8") as f:
            f.write(_to_pem(self.op_int2))
        op_int1_ossl = ossl_crypto.load_certificate(ossl_crypto.FILETYPE_PEM, _to_pem(self.op_int1).encode("utf-8"))
        cacerts_from_obj = validate_cacerts_bundle(
            tampered_signer_file, [self.op_v1_root_path], op_trust_loaded, signing_ca_ossl=op_int1_ossl
        )
        parsed_cacerts_fps = [
            x509.load_pem_x509_certificate(blk.encode("utf-8")).fingerprint(hashes.SHA256())
            for blk in _PEM_CERT_RE.findall(cacerts_from_obj)
        ]
        self.assertIn(self.op_int1.fingerprint(hashes.SHA256()), parsed_cacerts_fps)
        self.assertNotIn(self.op_int2.fingerprint(hashes.SHA256()), parsed_cacerts_fps)

        # Pathlen=0 on parent CA signing child issuing CA -> rejected by validate_signing_ca_objects
        pl_root_key = _gen_key()
        pl_root = _sign_cert("PL-Root", pl_root_key, _name("PL-Root"), pl_root_key, base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=3650), is_ca=True, key_usage=ca_ku)
        pl_parent_key = _gen_key()
        pl_parent = (
            x509.CertificateBuilder()
            .subject_name(_name("PL-Parent"))
            .issuer_name(pl_root.subject)
            .public_key(pl_parent_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(base_now - datetime.timedelta(days=10))
            .not_valid_after(base_now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(ca_ku, critical=True)
            .sign(pl_root_key, hashes.SHA256())
        )
        pl_child_key = _gen_key()
        pl_child = _sign_cert("PL-Child", pl_child_key, pl_parent.subject, pl_parent_key, base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=3650), is_ca=True, key_usage=ca_ku)
        pl_trust_path = os.path.join(f_dir, "pl_trust.pem")
        with open(pl_trust_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(pl_root) + _to_pem(pl_parent) + _to_pem(pl_child))
        pl_tb = TrustBundle.from_pem_file(pl_trust_path)
        pl_child_ossl = ossl_crypto.load_certificate(ossl_crypto.FILETYPE_PEM, _to_pem(pl_child).encode("utf-8"))
        pl_child_key_ossl = ossl_crypto.load_privatekey(ossl_crypto.FILETYPE_PEM, _key_to_pem(pl_child_key).encode("utf-8"))
        with self.assertRaises(ValueError):
            validate_signing_ca_objects(pl_child_ossl, pl_child_key_ossl, pl_tb)

        # 4c. Two same-subject, same-key roots with different path-length constraints (pathlen=0 vs unbounded):
        # startup and device issuance must succeed in both root orderings when a valid path exists.
        eq_pl_key = _gen_key()
        eq_root_pl0 = (
            x509.CertificateBuilder()
            .subject_name(_name("Eq-PathLen-Root"))
            .issuer_name(_name("Eq-PathLen-Root"))
            .public_key(eq_pl_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(base_now - datetime.timedelta(days=10))
            .not_valid_after(base_now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(ca_ku, critical=True)
            .sign(eq_pl_key, hashes.SHA256())
        )
        eq_root_unbounded = _sign_cert(
            "Eq-PathLen-Root", eq_pl_key, _name("Eq-PathLen-Root"), eq_pl_key,
            base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=3650),
            is_ca=True, key_usage=ca_ku,
        )
        eq_signer_key = _gen_key()
        eq_signer = _sign_cert(
            "Eq-PathLen-Signer", eq_signer_key, eq_root_unbounded.subject, eq_pl_key,
            base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=365),
            is_ca=True, key_usage=ca_ku,
        )
        eq_signer_path = os.path.join(f_dir, "eq_signer.pem")
        eq_signer_key_path = os.path.join(f_dir, "eq_signer.key.pem")
        eq_signer_crl_path = os.path.join(f_dir, "eq_signer.crl.pem")
        with open(eq_signer_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(eq_signer))
        with open(eq_signer_key_path, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(eq_signer_key))
        eq_crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(eq_signer.subject)
            .last_update(base_now - datetime.timedelta(days=1))
            .next_update(base_now + datetime.timedelta(days=365))
            .sign(eq_signer_key, hashes.SHA256())
        )
        with open(eq_signer_crl_path, "wb") as f:
            f.write(eq_crl.public_bytes(serialization.Encoding.PEM))

        for order_idx, root_pair in enumerate(((eq_root_pl0, eq_root_unbounded), (eq_root_unbounded, eq_root_pl0))):
            roots_bundle = os.path.join(f_dir, "eq_pl_roots_{0}.pem".format(order_idx))
            trust_bundle = os.path.join(f_dir, "eq_pl_trust_{0}.pem".format(order_idx))
            with open(roots_bundle, "w", encoding="utf-8") as f:
                f.write(_to_pem(root_pair[0]) + _to_pem(root_pair[1]))
            with open(trust_bundle, "w", encoding="utf-8") as f:
                f.write(_to_pem(root_pair[0]) + _to_pem(root_pair[1]) + _to_pem(eq_signer))
            cfg_eq_pl = self._write_cfg("true", self.birth_trust_path, trust_bundle, include_cahandler=False)
            with open(cfg_eq_pl, "a", encoding="utf-8") as f:
                f.write(
                    "[CAhandler]\n"
                    "handler_file = examples.ca_handler.openssl_ca_handler\n"
                    "issuing_ca_key = {0}\n"
                    "issuing_ca_cert = {1}\n"
                    "issuing_ca_crl = {2}\n"
                    "ca_cert_chain_list = [\"{3}\"]\n"
                    "cert_validity_days = 365\n"
                    "cert_save_path = {4}\n".format(
                        eq_signer_key_path, eq_signer_path, eq_signer_crl_path, roots_bundle, save_dir
                    )
                )
            srv_pl, _ = self._start_server(cfg_eq_pl, handler_cls=ESTSrvHandler)
            try:
                c_pl, b_pl = self._https_request(
                    srv_pl.server_address[1],
                    "POST",
                    "/.well-known/est/simpleenroll",
                    self.birth_leaf1,
                    self.dev_key_path,
                    _make_csr_b64("AP-SERIAL-001", self.dev_rekey),
                )
                self.assertEqual(c_pl, 200)
                self.assertEqual(_p7_b64_to_certs(b_pl)[0].issuer, eq_signer.subject)
            finally:
                srv_pl.shutdown()
                srv_pl.server_close()

        # Startup must FAIL if operational_trust has eq_root_unbounded, but ca_cert_chain_list only has eq_root_pl0
        pl0_only_chain = os.path.join(f_dir, "eq_pl0_only.pem")
        with open(pl0_only_chain, "w", encoding="utf-8") as f:
            f.write(_to_pem(eq_root_pl0))
        cfg_pl0_only = self._write_cfg("true", self.birth_trust_path, trust_bundle, include_cahandler=False)
        with open(cfg_pl0_only, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_key = {0}\n"
                "issuing_ca_cert = {1}\n"
                "issuing_ca_crl = {2}\n"
                "ca_cert_chain_list = [\"{3}\"]\n"
                "cert_validity_days = 365\n"
                "cert_save_path = {4}\n".format(
                    eq_signer_key_path, eq_signer_path, eq_signer_crl_path, pl0_only_chain, save_dir
                )
            )
        with self.assertRaises(ValueError):
            SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_pl0_only)

        # 5. Issuing CA itself expires + runtime config/file tampering cannot bypass startup policy + /cacerts-scoped capping
        # Cross-signed issuing CA: RootA (expires +50d, in /cacerts) and RootB (expires +3000d, only in operational_trust)
        ra_key = _gen_key()
        ra = _sign_cert("F3-ShortRoot", ra_key, _name("F3-ShortRoot"), ra_key, base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=50), is_ca=True, key_usage=ca_ku)
        rb_key = _gen_key()
        rb = _sign_cert("F3-LongRoot", rb_key, _name("F3-LongRoot"), rb_key, base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=3000), is_ca=True, key_usage=ca_ku)
        iss_key = _gen_key()
        iss_a = _sign_cert("F3-CrossIssuer", iss_key, ra.subject, ra_key, base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=40), is_ca=True, key_usage=ca_ku)
        iss_b = _sign_cert("F3-CrossIssuer", iss_key, rb.subject, rb_key, base_now - datetime.timedelta(days=10), base_now + datetime.timedelta(days=2000), is_ca=True, key_usage=ca_ku)

        ra_path = os.path.join(f_dir, "ra.pem")
        iss_a_path = os.path.join(f_dir, "iss_a.pem")
        iss_key_path = os.path.join(f_dir, "iss.key.pem")
        iss_crl_path = os.path.join(f_dir, "iss.crl.pem")
        op_trust_cross = os.path.join(f_dir, "op_trust_cross.pem")
        with open(ra_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(ra))
        with open(iss_a_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(iss_a))
        with open(iss_key_path, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(iss_key))
        crl_cross = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(iss_a.subject)
            .last_update(base_now - datetime.timedelta(days=1))
            .next_update(base_now + datetime.timedelta(days=365))
            .sign(iss_key, hashes.SHA256())
        )
        with open(iss_crl_path, "wb") as f:
            f.write(crl_cross.public_bytes(serialization.Encoding.PEM))
        with open(op_trust_cross, "w", encoding="utf-8") as f:
            f.write(_to_pem(ra) + _to_pem(rb) + _to_pem(iss_a) + _to_pem(iss_b) + self.op_v1_root_pem + _to_pem(self.op_int1))

        cfg_cross = self._write_cfg("true", self.birth_trust_path, op_trust_cross, include_cahandler=False)
        with open(cfg_cross, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_key = {0}\n"
                "issuing_ca_cert = {1}\n"
                "issuing_ca_crl = {2}\n"
                "ca_cert_chain_list = [\"{3}\"]\n"
                "cert_validity_days = 365\n"
                "cert_save_path = {4}\n".format(iss_key_path, iss_a_path, iss_crl_path, ra_path, save_dir)
            )

        with patch("est_proxy.mtls._utc_now", side_effect=lambda: now_ref[0]):
            srv, _ = self._start_server(cfg_cross, handler_cls=ESTSrvHandler)
            try:
                port = srv.server_address[1]
                # Tamper with config and signing files on disk after startup -> must NOT bypass strict mode or switch signer
                with open(cfg_cross, "w", encoding="utf-8") as f:
                    f.write("[Daemon]\nstrict_mtls = false\n[CAhandler]\nhandler_file = examples.ca_handler.openssl_ca_handler\n")
                with open(iss_a_path, "w", encoding="utf-8") as f:
                    f.write(_to_pem(self.op_int2))
                with open(iss_key_path, "w", encoding="utf-8") as f:
                    f.write(_key_to_pem(self.op_int2_key))

                csr = _make_csr_b64("AP-SERIAL-001", self.dev_rekey)
                c_ok, b_ok = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, csr)
                self.assertEqual(c_ok, 200)
                issued_cert = _p7_b64_to_certs(b_ok)[0]
                # Must be signed by startup-validated iss_a and capped at iss_a's +40d expiry
                self.assertEqual(issued_cert.issuer, iss_a.subject)
                self.assertEqual(
                    issued_cert.not_valid_after.replace(tzinfo=datetime.timezone.utc),
                    iss_a.not_valid_after.replace(tzinfo=datetime.timezone.utc),
                )

                # Advance past iss_a's +40d expiry (while ra is still valid to +50d):
                # both /simpleenroll AND /cacerts must return HTTP 500 without signing
                now_ref[0] = base_now + datetime.timedelta(days=45)
                with patch("OpenSSL.crypto.X509.sign") as mock_sign:
                    c_exp, _ = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, csr)
                    self.assertEqual(c_exp, 500)
                    c_ca_exp, _ = self._https_request(port, "GET", "/.well-known/est/cacerts", self.op_leaf1, self.dev_key_path)
                    self.assertEqual(c_ca_exp, 500)
                    mock_sign.assert_not_called()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_25_alternate_intermediate_shared_spki_pathlen_and_ordering(self):
        """Alternate same-subject/same-key intermediates with different pathLenConstraint succeed in any ordering and reject invalid-only paths."""
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        ca_ku = x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        )
        alt_dir = os.path.join(self.tmpdir.name, "alt_int_pl")
        os.makedirs(alt_dir, exist_ok=True)
        save_dir = os.path.join(alt_dir, "issued")
        os.makedirs(save_dir, exist_ok=True)

        root_key = _gen_key()
        root_cert = _sign_cert(
            "AltInt-Root", root_key, _name("AltInt-Root"), root_key,
            now - datetime.timedelta(days=10), now + datetime.timedelta(days=3650),
            is_ca=True, key_usage=ca_ku,
        )
        parent_key = _gen_key()
        parent_pl0 = (
            x509.CertificateBuilder()
            .subject_name(_name("AltInt-Parent"))
            .issuer_name(root_cert.subject)
            .public_key(parent_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=10))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(ca_ku, critical=True)
            .sign(root_key, hashes.SHA256())
        )
        parent_pl1 = (
            x509.CertificateBuilder()
            .subject_name(_name("AltInt-Parent"))
            .issuer_name(root_cert.subject)
            .public_key(parent_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=10))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(ca_ku, critical=True)
            .sign(root_key, hashes.SHA256())
        )
        child_key = _gen_key()
        child_signer = _sign_cert(
            "AltInt-ChildSigner", child_key, parent_pl1.subject, parent_key,
            now - datetime.timedelta(days=10), now + datetime.timedelta(days=365),
            is_ca=True, key_usage=ca_ku,
        )
        child_cert_path = os.path.join(alt_dir, "child_signer.pem")
        child_key_path = os.path.join(alt_dir, "child_signer.key.pem")
        child_crl_path = os.path.join(alt_dir, "child_signer.crl.pem")
        with open(child_cert_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(child_signer))
        with open(child_key_path, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(child_key))
        crl_obj = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(child_signer.subject)
            .last_update(now - datetime.timedelta(days=1))
            .next_update(now + datetime.timedelta(days=365))
            .sign(child_key, hashes.SHA256())
        )
        with open(child_crl_path, "wb") as f:
            f.write(crl_obj.public_bytes(serialization.Encoding.PEM))

        # 1. Both orderings ([parent_pl0, parent_pl1] and [parent_pl1, parent_pl0]) succeed
        for idx, pair in enumerate(((parent_pl0, parent_pl1), (parent_pl1, parent_pl0))):
            chain_path = os.path.join(alt_dir, "chain_{0}.pem".format(idx))
            trust_path = os.path.join(alt_dir, "trust_{0}.pem".format(idx))
            with open(chain_path, "w", encoding="utf-8") as f:
                f.write(_to_pem(pair[0]) + _to_pem(pair[1]) + _to_pem(root_cert))
            with open(trust_path, "w", encoding="utf-8") as f:
                f.write(_to_pem(root_cert) + _to_pem(pair[0]) + _to_pem(pair[1]) + _to_pem(child_signer))
            cfg = self._write_cfg("true", self.birth_trust_path, trust_path, include_cahandler=False)
            with open(cfg, "a", encoding="utf-8") as f:
                f.write(
                    "[CAhandler]\n"
                    "handler_file = examples.ca_handler.openssl_ca_handler\n"
                    "issuing_ca_key = {0}\n"
                    "issuing_ca_cert = {1}\n"
                    "issuing_ca_crl = {2}\n"
                    "ca_cert_chain_list = [\"{3}\"]\n"
                    "cert_validity_days = 365\n"
                    "cert_save_path = {4}\n".format(
                        child_key_path, child_cert_path, child_crl_path, chain_path, save_dir
                    )
                )
            srv, _ = self._start_server(cfg, handler_cls=ESTSrvHandler)
            try:
                port = srv.server_address[1]
                c_enr, b_enr = self._https_request(
                    port, "POST", "/.well-known/est/simpleenroll",
                    self.birth_leaf1, self.dev_key_path, _make_csr_b64("AP-SERIAL-001", self.dev_rekey),
                )
                self.assertEqual(c_enr, 200)
                issued = _p7_b64_to_certs(b_enr)[0]
                self.assertEqual(issued.issuer, child_signer.subject)

                c_reenr, _ = self._https_request(
                    port, "POST", "/.well-known/est/simplereenroll",
                    issued, self.rekey_path, _make_csr_b64("AP-SERIAL-001", _gen_key()),
                )
                self.assertEqual(c_reenr, 200)

                c_ca, _ = self._https_request(port, "GET", "/.well-known/est/cacerts", issued, self.rekey_path)
                self.assertEqual(c_ca, 200)
            finally:
                srv.shutdown()
                srv.server_close()

        # 2. Invalid-path rejection: only parent_pl0 (path_length=0) available -> startup fails
        invalid_chain = os.path.join(alt_dir, "chain_pl0_only.pem")
        invalid_trust = os.path.join(alt_dir, "trust_pl0_only.pem")
        with open(invalid_chain, "w", encoding="utf-8") as f:
            f.write(_to_pem(parent_pl0) + _to_pem(root_cert))
        with open(invalid_trust, "w", encoding="utf-8") as f:
            f.write(_to_pem(root_cert) + _to_pem(parent_pl0) + _to_pem(child_signer))
        cfg_bad = self._write_cfg("true", self.birth_trust_path, invalid_trust, include_cahandler=False)
        with open(cfg_bad, "a", encoding="utf-8") as f:
            f.write(
                "[CAhandler]\n"
                "handler_file = examples.ca_handler.openssl_ca_handler\n"
                "issuing_ca_key = {0}\n"
                "issuing_ca_cert = {1}\n"
                "issuing_ca_crl = {2}\n"
                "ca_cert_chain_list = [\"{3}\"]\n"
                "cert_validity_days = 365\n"
                "cert_save_path = {4}\n".format(
                    child_key_path, child_cert_path, child_crl_path, invalid_chain, save_dir
                )
            )
        with self.assertRaises(ValueError):
            SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_bad)

    def test_26_multilevel_simultaneous_alternate_intermediates_and_ordering(self):
        """Simultaneous same-subject/same-key alternatives at multiple intermediate levels succeed in any ordering and reject invalid paths."""
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        ca_ku = x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        )
        ml_dir = os.path.join(self.tmpdir.name, "ml_alt")
        os.makedirs(ml_dir, exist_ok=True)
        save_dir = os.path.join(ml_dir, "issued")
        os.makedirs(save_dir, exist_ok=True)

        root_key = _gen_key()
        root_cert = _sign_cert(
            "ML-Root", root_key, _name("ML-Root"), root_key,
            now - datetime.timedelta(days=10), now + datetime.timedelta(days=3650),
            is_ca=True, key_usage=ca_ku,
        )
        gp_key = _gen_key()
        gp_pl0 = (
            x509.CertificateBuilder()
            .subject_name(_name("ML-Grandparent"))
            .issuer_name(root_cert.subject)
            .public_key(gp_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=10))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(ca_ku, critical=True)
            .sign(root_key, hashes.SHA256())
        )
        gp_pl2 = (
            x509.CertificateBuilder()
            .subject_name(_name("ML-Grandparent"))
            .issuer_name(root_cert.subject)
            .public_key(gp_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=10))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=2), critical=True)
            .add_extension(ca_ku, critical=True)
            .sign(root_key, hashes.SHA256())
        )
        p_key = _gen_key()
        p_pl0 = (
            x509.CertificateBuilder()
            .subject_name(_name("ML-Parent"))
            .issuer_name(gp_pl2.subject)
            .public_key(p_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=10))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(ca_ku, critical=True)
            .sign(gp_key, hashes.SHA256())
        )
        p_pl1 = (
            x509.CertificateBuilder()
            .subject_name(_name("ML-Parent"))
            .issuer_name(gp_pl2.subject)
            .public_key(p_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=10))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(ca_ku, critical=True)
            .sign(gp_key, hashes.SHA256())
        )
        child_key = _gen_key()
        child_signer = _sign_cert(
            "ML-ChildSigner", child_key, p_pl1.subject, p_key,
            now - datetime.timedelta(days=10), now + datetime.timedelta(days=365),
            is_ca=True, key_usage=ca_ku,
        )
        child_cert_path = os.path.join(ml_dir, "child.pem")
        child_key_path = os.path.join(ml_dir, "child.key.pem")
        child_crl_path = os.path.join(ml_dir, "child.crl.pem")
        with open(child_cert_path, "w", encoding="utf-8") as f:
            f.write(_to_pem(child_signer))
        with open(child_key_path, "w", encoding="utf-8") as f:
            f.write(_key_to_pem(child_key))
        crl_obj = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(child_signer.subject)
            .last_update(now - datetime.timedelta(days=1))
            .next_update(now + datetime.timedelta(days=365))
            .sign(child_key, hashes.SHA256())
        )
        with open(child_crl_path, "wb") as f:
            f.write(crl_obj.public_bytes(serialization.Encoding.PEM))

        # 1. Simultaneous alternatives at both Grandparent and Parent levels in both orderings succeed
        orderings = [
            [gp_pl0, gp_pl2, p_pl0, p_pl1],
            [gp_pl2, gp_pl0, p_pl1, p_pl0],
        ]
        for idx, ints in enumerate(orderings):
            chain_path = os.path.join(ml_dir, "ml_chain_{0}.pem".format(idx))
            trust_path = os.path.join(ml_dir, "ml_trust_{0}.pem".format(idx))
            ints_pem = "".join(_to_pem(c) for c in ints)
            with open(chain_path, "w", encoding="utf-8") as f:
                f.write(ints_pem + _to_pem(root_cert))
            with open(trust_path, "w", encoding="utf-8") as f:
                f.write(_to_pem(root_cert) + ints_pem + _to_pem(child_signer))
            cfg = self._write_cfg("true", self.birth_trust_path, trust_path, include_cahandler=False)
            with open(cfg, "a", encoding="utf-8") as f:
                f.write(
                    "[CAhandler]\n"
                    "handler_file = examples.ca_handler.openssl_ca_handler\n"
                    "issuing_ca_key = {0}\n"
                    "issuing_ca_cert = {1}\n"
                    "issuing_ca_crl = {2}\n"
                    "ca_cert_chain_list = [\"{3}\"]\n"
                    "cert_validity_days = 365\n"
                    "cert_save_path = {4}\n".format(
                        child_key_path, child_cert_path, child_crl_path, chain_path, save_dir
                    )
                )
            srv, _ = self._start_server(cfg, handler_cls=ESTSrvHandler)
            try:
                port = srv.server_address[1]
                c_enr, b_enr = self._https_request(
                    port, "POST", "/.well-known/est/simpleenroll",
                    self.birth_leaf1, self.dev_key_path, _make_csr_b64("AP-SERIAL-001", self.dev_rekey),
                )
                self.assertEqual(c_enr, 200)
                issued = _p7_b64_to_certs(b_enr)[0]
                self.assertEqual(issued.issuer, child_signer.subject)

                c_reenr, _ = self._https_request(
                    port, "POST", "/.well-known/est/simplereenroll",
                    issued, self.rekey_path, _make_csr_b64("AP-SERIAL-001", _gen_key()),
                )
                self.assertEqual(c_reenr, 200)

                c_ca, _ = self._https_request(port, "GET", "/.well-known/est/cacerts", issued, self.rekey_path)
                self.assertEqual(c_ca, 200)
            finally:
                srv.shutdown()
                srv.server_close()

        # 2. Invalid-path rejection when either level has only path_length=0
        for bad_idx, bad_ints in enumerate(([gp_pl0, p_pl1], [gp_pl2, p_pl0])):
            bad_chain = os.path.join(ml_dir, "bad_chain_{0}.pem".format(bad_idx))
            bad_trust = os.path.join(ml_dir, "bad_trust_{0}.pem".format(bad_idx))
            bad_pem = "".join(_to_pem(c) for c in bad_ints)
            with open(bad_chain, "w", encoding="utf-8") as f:
                f.write(bad_pem + _to_pem(root_cert))
            with open(bad_trust, "w", encoding="utf-8") as f:
                f.write(_to_pem(root_cert) + bad_pem + _to_pem(child_signer))
            cfg_bad = self._write_cfg("true", self.birth_trust_path, bad_trust, include_cahandler=False)
            with open(cfg_bad, "a", encoding="utf-8") as f:
                f.write(
                    "[CAhandler]\n"
                    "handler_file = examples.ca_handler.openssl_ca_handler\n"
                    "issuing_ca_key = {0}\n"
                    "issuing_ca_cert = {1}\n"
                    "issuing_ca_crl = {2}\n"
                    "ca_cert_chain_list = [\"{3}\"]\n"
                    "cert_validity_days = 365\n"
                    "cert_save_path = {4}\n".format(
                        child_key_path, child_cert_path, child_crl_path, bad_chain, save_dir
                    )
                )
            with self.assertRaises(ValueError):
                SecureServer(("127.0.0.1", 0), ESTSrvHandler, cfg_file=cfg_bad)

    def test_27_bounded_ca_path_exploration_and_budget_fail_closed(self):
        """CA path exploration enforces step and attempt budgets, prunes impossible paths early, and fails closed with logging."""
        import logging
        from est_proxy.mtls import _verify_ca_against_roots, _CAPathBudgetExceededError

        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        ca_ku = x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        )
        root_key = _gen_key()
        root_cert = _sign_cert(
            "Budget-Root", root_key, _name("Budget-Root"), root_key,
            now - datetime.timedelta(days=10), now + datetime.timedelta(days=3650),
            is_ca=True, key_usage=ca_ku,
        )
        p_key = _gen_key()
        # Create 4 failing same-subject/same-key intermediates (wrong issuer key) + 1 valid intermediate at the end
        wrong_key = _gen_key()
        bad_ints = [
            _sign_cert(
                "Budget-Parent", p_key, root_cert.subject, wrong_key,
                now - datetime.timedelta(days=10), now + datetime.timedelta(days=3650),
                is_ca=True, key_usage=ca_ku,
            )
            for _ in range(4)
        ]
        good_int = _sign_cert(
            "Budget-Parent", p_key, root_cert.subject, root_key,
            now - datetime.timedelta(days=10), now + datetime.timedelta(days=3650),
            is_ca=True, key_usage=ca_ku,
        )
        leaf_ca_key = _gen_key()
        leaf_ca = _sign_cert(
            "Budget-Child", leaf_ca_key, good_int.subject, p_key,
            now - datetime.timedelta(days=10), now + datetime.timedelta(days=365),
            is_ca=True, key_usage=ca_ku,
        )

        to_ossl = lambda c: ossl_crypto.load_certificate(ossl_crypto.FILETYPE_PEM, _to_pem(c).encode("utf-8"))
        root_ossl = to_ossl(root_cert)
        bad_ossls = [to_ossl(c) for c in bad_ints]
        good_ossl = to_ossl(good_int)
        leaf_ca_ossl = to_ossl(leaf_ca)

        test_logger = logging.getLogger("test_budget")

        # 1. Within budget: finds valid alternate path even when preceded by failing same-subject intermediates
        chain = _verify_ca_against_roots(
            leaf_ca_ossl, [root_ossl], bad_ossls + [good_ossl],
            verify_time=now, for_leaf_issuance=True, logger=test_logger,
        )
        self.assertEqual(len(chain), 3)

        # 2. Exceeding verification attempt budget fails closed with clear warning
        with self.assertLogs(test_logger, level="WARNING") as warn_logs:
            with self.assertRaises(_CAPathBudgetExceededError):
                _verify_ca_against_roots(
                    leaf_ca_ossl, [root_ossl], bad_ossls + [good_ossl],
                    verify_time=now, for_leaf_issuance=True, logger=test_logger,
                    max_attempts=2,
                )
        self.assertTrue(any("budget" in m.lower() or "attempts" in m.lower() for m in warn_logs.output))

        # 3. Exceeding traversal step budget fails closed with clear warning
        with self.assertLogs(test_logger, level="WARNING") as step_logs:
            with self.assertRaises(_CAPathBudgetExceededError):
                _verify_ca_against_roots(
                    leaf_ca_ossl, [root_ossl], bad_ossls + [good_ossl],
                    verify_time=now, for_leaf_issuance=True, logger=test_logger,
                    max_steps=2,
                )
        self.assertTrue(any("budget" in m.lower() or "steps" in m.lower() for m in step_logs.output))

        # 4. Early pruning: expired and pathlen=0 intermediates do not waste verification attempts
        expired_int = _sign_cert(
            "Budget-Parent", p_key, root_cert.subject, root_key,
            now - datetime.timedelta(days=30), now - datetime.timedelta(days=1),
            is_ca=True, key_usage=ca_ku,
        )
        pl0_int = (
            x509.CertificateBuilder()
            .subject_name(_name("Budget-Parent"))
            .issuer_name(root_cert.subject)
            .public_key(p_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=10))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(ca_ku, critical=True)
            .sign(root_key, hashes.SHA256())
        )
        pruned_chain = _verify_ca_against_roots(
            leaf_ca_ossl, [root_ossl], [to_ossl(expired_int), to_ossl(pl0_int), good_ossl],
            verify_time=now, for_leaf_issuance=True, logger=test_logger,
            max_attempts=1,
        )
        self.assertEqual(len(pruned_chain), 3)

    def test_28_pkcs7_conversion_failures_return_500_and_cleanup_tmpfiles(self):
        """PKCS#7 conversion failures (nonzero exit, exception, missing/empty/malformed output) return HTTP 500 and clean temp files."""
        cfg = self._write_cfg("true", self.birth_trust_path, self.op_trust_path, with_openssl_ca=True)
        srv, _ = self._start_server(cfg, handler_cls=ESTSrvHandler)
        try:
            port = srv.server_address[1]
            csr = _make_csr_b64("AP-SERIAL-001", self.dev_rekey)

            def _assert_all_endpoints_500(mock_call_fn):
                created_tmpfiles = []
                orig_ntf = tempfile.NamedTemporaryFile

                def _tracking_ntf(*args, **kwargs):
                    fobj = orig_ntf(*args, **kwargs)
                    created_tmpfiles.append(fobj.name)
                    return fobj

                with patch("est_proxy.est_handler.tempfile.NamedTemporaryFile", side_effect=_tracking_ntf), \
                     patch("est_proxy.est_handler.subprocess.call", side_effect=mock_call_fn):
                    c1, b1 = self._https_request(port, "POST", "/.well-known/est/simpleenroll", self.birth_leaf1, self.dev_key_path, csr)
                    self.assertEqual(c1, 500)
                    self.assertEqual(b1, "")

                    c2, b2 = self._https_request(port, "POST", "/.well-known/est/simplereenroll", self.op_leaf1, self.dev_key_path, csr)
                    self.assertEqual(c2, 500)
                    self.assertEqual(b2, "")

                    c3, b3 = self._https_request(port, "GET", "/.well-known/est/cacerts", self.op_leaf1, self.dev_key_path)
                    self.assertEqual(c3, 500)
                    self.assertEqual(b3, "")

                self.assertGreaterEqual(len(created_tmpfiles), 3)
                for path in created_tmpfiles:
                    self.assertFalse(os.path.exists(path), "Temp file leaked: {0}".format(path))

            # 1. Nonzero OpenSSL exit status
            with self.assertLogs(srv.logger, level="ERROR") as err_logs:
                _assert_all_endpoints_500(lambda cmd: 1)
            self.assertTrue(any("PKCS#7 conversion failed after certificate issuance" in m for m in err_logs.output))

            # 2. Execution exception
            def _raise_exec(cmd):
                raise OSError("openssl binary failed")
            _assert_all_endpoints_500(_raise_exec)

            # 3. Missing PKCS#7 output file
            def _missing_out(cmd):
                out_idx = cmd.index("-out") + 1
                if os.path.exists(cmd[out_idx]):
                    os.remove(cmd[out_idx])
                return 0
            _assert_all_endpoints_500(_missing_out)

            # 4. Empty PKCS#7 output file
            def _empty_out(cmd):
                out_idx = cmd.index("-out") + 1
                with open(cmd[out_idx], "w", encoding="utf-8") as f:
                    f.write("   \n")
                return 0
            _assert_all_endpoints_500(_empty_out)

            # 5. Malformed PKCS#7 output (wrapped PEM)
            def _malformed_out(cmd):
                out_idx = cmd.index("-out") + 1
                with open(cmd[out_idx], "w", encoding="utf-8") as f:
                    f.write("-----BEGIN PKCS7-----\nnot-valid-base64!!\n-----END PKCS7-----\n")
                return 0
            _assert_all_endpoints_500(_malformed_out)

            # 6. Malformed unwrapped output (no PEM markers, non-base64 / non-PKCS7)
            def _malformed_unwrapped_out(cmd):
                out_idx = cmd.index("-out") + 1
                with open(cmd[out_idx], "w", encoding="utf-8") as f:
                    f.write("pkcs7_struc_not_valid_base64")
                return 0
            _assert_all_endpoints_500(_malformed_unwrapped_out)

            # 7. Valid base64 but not a valid PKCS#7 certificate payload
            def _non_pkcs7_b64_out(cmd):
                out_idx = cmd.index("-out") + 1
                with open(cmd[out_idx], "w", encoding="utf-8") as f:
                    f.write(base64.b64encode(b"not-a-pkcs7-der-structure").decode("ascii"))
                return 0
            _assert_all_endpoints_500(_non_pkcs7_b64_out)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
