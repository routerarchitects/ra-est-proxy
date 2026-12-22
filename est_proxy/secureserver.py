# -*- coding: utf-8 -*-
""" HTTPServer based secure server """
import importlib
import json
import socket
import struct
from socketserver import ThreadingMixIn
from http.server import HTTPServer
from tlslite.api import TLSSocketServerMixIn, parsePEMKey, X509CertChain, TLSLocalAlert, TLSRemoteAlert, TLSError, AlertDescription
# from tlslite.utils.compat import b2a_hex, a2b_hex
# pylint: disable=E0401
from est_proxy.helper import config_load, logger_setup, hssrv_options_get, connection_log, uts_now, ca_handler_get
from est_proxy.mtls import TrustBundle, StrictMTLSChecker, validate_operational_signing_ca, validate_cacerts_bundle, validate_signing_ca_objects

DEFAULT_BIRTH_TRUST_FILE = '/usr/local/est_proxy/data/certs/birth-trust.pem'
DEFAULT_OPERATIONAL_TRUST_FILE = '/usr/local/est_proxy/data/certs/operational-trust.pem'

class SecureServer(ThreadingMixIn, TLSSocketServerMixIn, HTTPServer):
    """ Secure server """
    logger = None
    debug = False
    cfg_file = None
    config_dic = {}
    strict_mtls = True
    birth_trust = None
    operational_trust = None
    mtls_checker = None
    cahandler = None
    validated_cacerts_pem = None
    validated_signing_ca = None
    validated_signing_key = None
    validated_cahandler_cfg = None

    def __init__(self, *args, **kwargs):
        # get cfg_file name and load config
        self.cfg_file = kwargs.pop('cfg_file', None)
        self.config_dic = {}
        self._config_load()
        # Instantiate the superclass
        super().__init__(*args, **kwargs)

    def _config_load(self):
        """ load config from file """

        config_dic = config_load(cfg_file=self.cfg_file)
        if 'DEFAULT' in config_dic:
            self.debug = config_dic.getboolean('DEFAULT', 'debug', fallback=False)
            self.config_dic['connection_log'] = config_dic.getboolean('DEFAULT', 'connection_log', fallback=False)
        else:
            self.default = False
            self.config_dic['connection_log'] = False

        self.logger = logger_setup(self.debug, cfg_file=self.cfg_file)
        self.strict_mtls = True
        self.birth_trust = None
        self.operational_trust = None
        self.mtls_checker = None
        self.cahandler = None
        self.validated_cacerts_pem = None
        self.validated_signing_ca = None
        self.validated_signing_key = None
        self.validated_cahandler_cfg = None

        if 'Daemon' in config_dic:
            self.config_dic['Daemon'] = {}
            if 'key_file' in config_dic['Daemon']:
                try:
                    # load key
                    key_file = open(config_dic.get('Daemon', 'key_file', fallback=None), 'rb').read()
                    key_file = str(key_file, 'utf-8')
                    self.config_dic['Daemon']['key_file'] = parsePEMKey(key_file, private=True, implementations=["python"])
                except BaseException:
                    self.logger.error('Secureserver._load_config() key_file {0} could not be loaded.'.format(config_dic['Daemon']['key_file']))
            else:
                self.logger.error('Secureserver._load_config() Daemon configured but no key_file specified.')

            if 'cert_file' in config_dic['Daemon']:
                # load cert
                try:
                    cert_file = open(config_dic.get('Daemon', 'cert_file', fallback=None), 'rb').read()
                    cert_file = str(cert_file, 'utf-8')
                    cert_chain = X509CertChain()
                    cert_chain.parsePemList(cert_file)
                    self.config_dic['Daemon']['cert_file'] = cert_chain
                except BaseException:
                    self.logger.error('Secureserver._load_config() cert_file {0} could not be loaded.'.format(config_dic['Daemon']['cert_file']))
            else:
                self.logger.error('Secureserver._load_config() Daemon configured but no cert_file specified.')

            if 'strict_mtls' in config_dic['Daemon']:
                self.strict_mtls = config_dic.getboolean('Daemon', 'strict_mtls')
            else:
                self.strict_mtls = True

            self.config_dic['Daemon']['strict_mtls'] = self.strict_mtls

            if self.strict_mtls:
                birth_trust_file = config_dic.get('Daemon', 'birth_trust_file', fallback=DEFAULT_BIRTH_TRUST_FILE)
                operational_trust_file = config_dic.get('Daemon', 'operational_trust_file', fallback=DEFAULT_OPERATIONAL_TRUST_FILE)
                birth_crl_file = config_dic.get('Daemon', 'birth_crl_file', fallback=None)
                operational_crl_file = config_dic.get('Daemon', 'operational_crl_file', fallback=None)

                self.birth_trust = TrustBundle.from_pem_file(
                    birth_trust_file, crl_path=birth_crl_file, logger=self.logger
                )
                self.operational_trust = TrustBundle.from_pem_file(
                    operational_trust_file, crl_path=operational_crl_file, logger=self.logger
                )
                overlap_issuers = self.birth_trust.issuing_ca_fps & self.operational_trust.issuing_ca_fps
                if overlap_issuers:
                    self.logger.info(
                        'Birth and Operational trust bundles share %d authorized Issuing CA(s); endpoint authorization remains governed independently by each trust policy.',
                        len(overlap_issuers),
                    )
                if 'CAhandler' not in config_dic:
                    raise ValueError(
                        "Strict mTLS requires [CAhandler] configuration with an OpenSSL CA handler."
                    )

                handler_file = config_dic.get('CAhandler', 'handler_file', fallback='').strip()
                if not handler_file:
                    raise ValueError(
                        "Strict mTLS requires [CAhandler] handler_file to be explicitly configured."
                    )

                normalized_handler = ca_handler_get(self.logger, handler_file)
                if normalized_handler != 'examples.ca_handler.openssl_ca_handler':
                    raise ValueError(
                        "Strict mTLS cannot validate the active operational signing CA for configured CAhandler '{0}'.".format(
                            handler_file
                        )
                    )

                try:
                    ca_handler_module = importlib.import_module(normalized_handler)
                    self.cahandler = ca_handler_module.CAhandler
                except Exception as err:
                    raise ValueError(
                        "Strict mTLS failed to import configured CAhandler '{0}': {1}".format(
                            normalized_handler, err
                        )
                    ) from err

                signing_ca_path = config_dic.get('CAhandler', 'issuing_ca_cert', fallback=None)
                signing_key_path = config_dic.get('CAhandler', 'issuing_ca_key', fallback=None)
                signing_key_passphrase = config_dic.get('CAhandler', 'issuing_ca_key_passphrase', fallback=None)
                signing_info = validate_operational_signing_ca(
                    signing_ca_path,
                    self.operational_trust,
                    signing_key_path=signing_key_path,
                    signing_key_passphrase=signing_key_passphrase,
                    logger=self.logger,
                )
                self.validated_signing_ca = signing_info['ca_ossl']
                self.validated_signing_key = signing_info['ca_key_ossl']
                chain_list_raw = config_dic.get('CAhandler', 'ca_cert_chain_list', fallback=None)
                if not chain_list_raw:
                    raise ValueError("Strict mTLS requires [CAhandler] ca_cert_chain_list to be configured.")
                try:
                    chain_list = json.loads(chain_list_raw)
                except Exception as err:
                    raise ValueError("Invalid [CAhandler] ca_cert_chain_list JSON: {0}".format(err)) from err
                self.validated_cacerts_pem = validate_cacerts_bundle(
                    signing_ca_path,
                    chain_list,
                    self.operational_trust,
                    logger=self.logger,
                    signing_ca_ossl=self.validated_signing_ca,
                )
                validate_signing_ca_objects(
                    self.validated_signing_ca,
                    self.validated_signing_key,
                    self.operational_trust,
                    signing_ca_label=signing_ca_path or 'issuing_ca_cert',
                    logger=self.logger,
                    cacerts_pem=self.validated_cacerts_pem,
                )
                self.validated_cahandler_cfg = dict(config_dic['CAhandler'])
                self.mtls_checker = StrictMTLSChecker(
                    self.birth_trust, self.operational_trust, logger=self.logger
                )
                self.config_dic['Daemon']['mtls_checker'] = self.mtls_checker
                self.logger.info('Strict mTLS client certificate validation is enabled.')
            else:
                self.logger.warning(
                    'strict_mtls is disabled; legacy client authentication is active and client certificates are not validated against a trusted CA.'
                )

        if 'SRP' in config_dic and not self.strict_mtls:
            self.config_dic['SRP'] = {}
            if 'userdb' in config_dic['SRP']:
                self.config_dic['SRP']['userdb'] = config_dic['SRP']['userdb']

    def handshake(self, connection):
        # pylint: disable=W0221
        self.logger.debug('SecureServer.handshake()')

        hs_options = hssrv_options_get(self.logger, self.config_dic)
        request_pha = not self.strict_mtls
        require_pha = True

        result = False
        try:
            start = uts_now()
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 5))
            connection.client_cert_required = require_pha
            connection.handshakeServer(**hs_options)
            if request_pha:
                try:
                    for _ele in connection.request_post_handshake_auth():
                        pass
                except BaseException as err_:
                    # if we can't do PHA, we can't do it
                    self.logger.debug(err_)
            stop = uts_now()

            if self.strict_mtls and self.mtls_checker:
                self.mtls_checker(connection)

            if 'connection_log' in self.config_dic and self.config_dic['connection_log']:
                connection_log(self.logger, connection, stop-start)
            result = True

        except TLSRemoteAlert as _err:
            # pylint: disable=R1705
            if _err.description == AlertDescription.user_canceled:
                self.logger.error('TLSRemoteAlert: user_canceled')
            else:
                self.logger.error('TLSRemoteAlert: %s', _err)
                try:
                    self.logger.error('TLSRemoteAlert: %s', _err.message)
                except BaseException:
                    pass
        except TLSLocalAlert as _err:
            # pylint: disable=R1705
            if _err.description == AlertDescription.handshake_failure:
                self.logger.error('TLSLocalAlert: Unable to negotiate mutually acceptable parameters')
            else:
                self.logger.error('TLSLocalAlert: %s', _err)
                try:
                    self.logger.error('TLSLocalAlert message: %s', _err.message)
                except BaseException:
                    pass
        except TLSError as _err:
            self.logger.error('TLSError: %s', _err)
        except BaseException as _err:
            self.logger.error('Error: %s', _err)

        connection.ignoreAbruptClose = False
        # print(connection.session.clientCertChain)
        # print(connection.session.serverCertChain)

        return result
