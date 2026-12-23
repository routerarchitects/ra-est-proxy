<!-- markdownlint-disable  MD013 -->
<!-- wiki-title Configuration options for est_proxy -->
# est_proxy configuration

est_proxy will be configured by a global configuration which needs to be specified when starting the proxy.

```bash
grindsa@rlh:~# est_proxy -c  est_proxy.cfg
```

## configuration options for est_proxy

| Section | Option | Description | Values | default|
| :-------| :------| :-----------| :------| :------|
| `DEFAULT` | `debug`  | Debug mode| True/False| False|
| `Daemon` | `address` | listing IP of est_proxy | True/False | None|
| `Daemon` | `port` | listening port of est_proxy  | integer | 1443|
| `Daemon` | `key_file` | key file in pem format   | True/False | None|
| `Daemon` | `cert_file` | certifcate file in pem format  | Integer  |None |
| `Daemon` | `strict_mtls` | Enforce strict mTLS client certificate chain, endpoint, signing CA, and CSR identity validation | True/False | True |
| `Daemon` | `birth_trust_file` | PEM bundle containing Birth Root CA and Issuing CA certificates (required when `strict_mtls = true`) | file path | `/usr/local/est_proxy/data/certs/birth-trust.pem` |
| `Daemon` | `operational_trust_file` | PEM bundle containing Operational Root CA and Issuing CA certificates (required when `strict_mtls = true`) | file path | `/usr/local/est_proxy/data/certs/operational-trust.pem` |
| `Daemon` | `birth_crl_file` | Optional PEM CRL bundle for Birth CA leaf revocation checking | file path | None |
| `Daemon` | `operational_crl_file` | Optional PEM CRL bundle for Operational CA leaf revocation checking (e.g. `/usr/local/est_proxy/data/openssl-ca/issuer-crl.pem`) | file path | None |
| `CAhandler` | `handler_file` | path and name of ca_handler file to be loaded. If not specified `est_proxy/ca_handler.py` will be loaded | examples/ca_handler/openssl_hander.py | `est_proxy/ca_handler.py`|
| `Logging` | `log_format` | logging formatter | [logging.Formatter](https://docs.python.org/3/library/logging.html#logging.Formatter) | `'%(message)s'`|

## Strict mTLS & Migration Notes

- `strict_mtls` defaults to `True` (including when omitted from `[Daemon]`). Existing installations must provision `birth-trust.pem` and `operational-trust.pem` before upgrading, or explicitly set `strict_mtls = false` during migration.
- When `strict_mtls = true` and `openssl_ca_handler` is configured, `[CAhandler] issuing_ca_cert`, `issuing_ca_key`, and `ca_cert_chain_list` are validated at startup against `operational_trust_file`. The `/cacerts` response bundle is retained in memory and must itself contain a complete authorized path from `issuing_ca_cert` to an approved Operational Root CA that permits device certificate issuance (including `pathLenConstraint` checks across bounded alternate root/intermediate path exploration, which fails closed if exploration budgets are exceeded). Other CA backends that cannot expose their active signing CA at startup fail closed in strict mode.
- Before every `/simpleenroll`, `/simplereenroll`, and `/cacerts` operation in strict mode, the exact startup-validated signing CA certificate, private key, and verified CA hierarchy within `/cacerts` are validated against the current UTC time; requests fail with HTTP 500 if any CA in the hierarchy is expired, not yet valid, or unauthorized. Issued operational certificate `notAfter` is capped at the earliest `notAfter` in the verified signing hierarchy, and warnings are logged when any CA in the hierarchy expires within 30 days.
- `birth_trust_file` and `operational_trust_file` may contain distinct or overlapping/identical CA hierarchies. Endpoint authorization independently validates the client certificate against the endpoint's required trust policy (`/simpleenroll` -> `birth_trust_file`; `/simplereenroll` and `/cacerts` -> `operational_trust_file`).
- A certificate satisfying both trust policies is intentionally eligible for both enrollment operations and CA retrieval. Shared trust policies do not provide cryptographically enforced Birth-vs-Operational role separation, and compromise of a shared issuing private key affects both policies; deployments requiring strict role separation should configure disjoint authorized issuing CA keys and trust bundles.
- Server TLS trust (`cert_file`/`key_file` vs. AP `insta.pem`) is independent of client authentication trust (`birth_trust_file`/`operational_trust_file`).
- When overlapping trust policies are used and access must be denied across all endpoints, apply CRL revocations consistently to both `birth_crl_file` and `operational_crl_file`.

## Signing CA and Trust Configuration Restart Requirements

- `est_proxy` validates the operational signing CA and private key at startup, while `openssl_ca_handler` reloads signing material during request processing.
- Stop `est_proxy` before replacing or modifying any of the following:
  - Operational signing CA certificate (`issuing_ca_cert`)
  - Operational signing private key (`issuing_ca_key`)
  - `/cacerts` CA chain files (`ca_cert_chain_list`)
  - Birth trust bundle (`birth_trust_file`)
  - Operational trust bundle (`operational_trust_file`)
  - Relevant CA signing configuration (`[CAhandler]`)
- Never replace signing CA files while `est_proxy` is running.
- Start `est_proxy` again after modifying these files so strict startup validation is performed against the updated configuration.
- During CA rotation, update `operational_trust_file` to authorize the new signing CA while retaining previously authorized issuers where existing devices still require them.

## CRL Revocation Policy

- Revocation checking is optional and disabled when `birth_crl_file` / `operational_crl_file` is not configured.
- Configured CRLs must be valid, current, and signed by the respective Issuing CAs; checking fails closed when a required CRL is missing, expired, invalid, or unverifiable.
- The server performs leaf certificate revocation checking (`X509StoreFlags.CRL_CHECK`).
- When multiple Issuing CAs are trusted in a bundle and revocation checking is enabled, all corresponding CRLs must be included in the CRL bundle.
- CRLs are loaded at startup; restart `est_proxy` after modifying CRL files.

The options for the `CAHandler` section depend on the CA handler.

Instructions for [Insta Certifier](certifier.md)

Instructions for [Microsoft Certification Authority Web Enrollment Service](mscertsrv.md)

Instructions for [XCA handler](xca.md)

Instructions for [Openssl based CA handler](openssl.md)
