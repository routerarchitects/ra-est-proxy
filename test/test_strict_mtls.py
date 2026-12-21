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

    def _write_cfg(self, strict_mtls="true", birth_trust=None, op_trust=None, birth_crl=None, srp_db=None, with_openssl_ca=False):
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
        if with_openssl_ca:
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

        # Overlapping Birth and Operational Issuing CA -> startup failure
        overlap_cfg = self._write_cfg("true", self.birth_trust_path, self.birth_trust_path)
        with self.assertRaises(ValueError):
            SecureServer(("127.0.0.1", 0), _StubESTHandler, cfg_file=overlap_cfg)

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


if __name__ == "__main__":
    unittest.main()
