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
| `Daemon` | `strict_mtls` | Enforce strict mTLS client certificate chain, endpoint, and CSR identity validation | True/False | False |
| `Daemon` | `birth_trust_file` | PEM bundle containing Birth Root CA and Issuing CA certificates (required when `strict_mtls = true`) | file path | None |
| `Daemon` | `operational_trust_file` | PEM bundle containing Operational Root CA and Issuing CA certificates (required when `strict_mtls = true`) | file path | None |
| `Daemon` | `birth_crl_file` | Optional PEM CRL bundle for Birth CA leaf revocation checking (`CRL_CHECK`, fails closed if required CRL is missing/expired/invalid) | file path | None |
| `Daemon` | `operational_crl_file` | Optional PEM CRL bundle for Operational CA leaf revocation checking (`CRL_CHECK`, fails closed if required CRL is missing/expired/invalid) | file path | None |
| `CAhandler` | `handler_file` | path and name of ca_handler file to be loaded. If not specified `est_proxy/ca_handler.py` will be loaded | examples/ca_handler/openssl_hander.py | `est_proxy/ca_handler.py`|
| `Logging` | `log_format` | logging formatter | [logging.Formatter](https://docs.python.org/3/library/logging.html#logging.Formatter) | `'%(message)s'`|

The options for the `CAHandler` section depend on the CA handler.

Instructions for [Insta Certifier](certifier.md)

Instructions for [Microsoft Certification Authority Web Enrollment Service](mscertsrv.md)

Instructions for [XCA handler](xca.md)

Instructions for [Openssl based CA handler](openssl.md)
