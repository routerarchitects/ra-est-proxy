# -*- coding: utf-8 -*-
""" http based est protocol handler """
import base64
import os
import tempfile
import subprocess
import importlib
from http.server import BaseHTTPRequestHandler
from cryptography.hazmat.primitives.serialization import pkcs7
# pylint: disable=E0401
from est_proxy.helper import config_load, ca_handler_get, logger_setup # ,b64_encode, cert_san_get, cert_extensions_get, cert_eku_get
from est_proxy.mtls import verify_client_cert_chain, validate_csr_and_identity
from est_proxy.version import __version__

class ESTSrvHandler(BaseHTTPRequestHandler):
    """ serverside of est protocol handler """
    cahandler = None
    debug = False
    cfg_file = None
    logger = None
    openssl_bin = None
    connection = None
    strict_mtls = True
    birth_trust = None
    operational_trust = None
    validated_cacerts_pem = None
    validated_signing_ca = None
    validated_signing_key = None
    validated_cahandler_cfg = None
    protocol_version = "HTTP/1.1"
    server_version = 'est_proxy'
    sys_version = __version__

    def __init__(self, *args, **kwargs):
        """ init function """
        # get config and logger file
        try:
            self.cfg_file = args[2].__dict__['cfg_file']
        except BaseException:
            # self.logger.error('ESTSrvHandler.__init__ cfg_file load from args failed')
            self.cfg_file = 'est_proxy.cfg'
        try:
            self.logger = args[2].__dict__['logger']
        except BaseException:
            self.logger = logger_setup(self.debug, cfg_file=self.cfg_file)
        try:
            # store connection settings
            self.connection = args[0]
        except BaseException as err_:
            self.logger.error('ESTSrvHandler.__init__ store connection settings failed: {0}'.format(err_))
        try:
            server = args[2]
            if hasattr(server, 'strict_mtls'):
                self.strict_mtls = bool(server.strict_mtls)
            self.birth_trust = getattr(server, 'birth_trust', None)
            self.operational_trust = getattr(server, 'operational_trust', None)
            self.validated_cacerts_pem = getattr(server, 'validated_cacerts_pem', None)
            self.validated_signing_ca = getattr(server, 'validated_signing_ca', None)
            self.validated_signing_key = getattr(server, 'validated_signing_key', None)
            self.validated_cahandler_cfg = getattr(server, 'validated_cahandler_cfg', None)
            server_cahandler = getattr(server, 'cahandler', None)
            if self.strict_mtls and server_cahandler is not None:
                self.cahandler = server_cahandler
        except BaseException:
            pass
        if not self.openssl_bin or not self.cahandler:
            try:
                self._config_load()
            except BaseException as err_:
                self.logger.error('ESTSrvHandler.__init__ config_load failed: {0}'.format(err_))
                self.cahandler = None
        try:
            super().__init__(*args, **kwargs)
        except BaseException as err_:
            self.logger.error('ESTSrvHandler.__init__ superclass init failed: {0}'.format(err_))

    def _cacerts_get(self):
        """ get ca certificates """
        self.logger.debug('ESTSrvHandler._cacerts_get()')
        ca_pkcs7 = None
        try:
            ca_handler = self.cahandler(self.cfg_file, self.logger)
            if self.strict_mtls:
                ca_handler.strict_mtls = True
                if self.operational_trust is not None:
                    ca_handler.operational_trust = self.operational_trust
                if self.validated_cacerts_pem is not None:
                    ca_handler.validated_cacerts_pem = self.validated_cacerts_pem
                if self.validated_signing_ca is not None:
                    ca_handler.validated_signing_ca = self.validated_signing_ca
                if self.validated_signing_key is not None:
                    ca_handler.validated_signing_key = self.validated_signing_key
                if self.validated_cahandler_cfg is not None:
                    ca_handler.validated_cahandler_cfg = self.validated_cahandler_cfg
            else:
                ca_handler.strict_mtls = False
            with ca_handler:
                # get ca_certs
                ca_certs = ca_handler.ca_certs_get()
                # convert pem to pkcs#7
                if ca_certs:
                    ca_pkcs7 = self._pkcs7_convert(ca_certs)
                    if not ca_pkcs7:
                        self.logger.error('ESTSrvHandler._cacerts_get(): PKCS#7 conversion failed for CA certificates')
                else:
                    self.logger.error('ESTSrvHandler._cacerts_get(): no cacerts returned from handler')
        except BaseException as err_:
            self.logger.error('ESTSrvHandler._cacerts_get() failed: %s', err_)
            ca_pkcs7 = None
        self.logger.debug('ESTSrvHandler._cacerts_get() ended with: {0}'.format(bool(ca_pkcs7)))
        return ca_pkcs7

    def _auth_check(self, required_role=None):
        """ authenticate client connection """
        self.logger.debug('ESTSrvHandler._auth_check()')
        authenticated = False
        session = getattr(self.connection, 'session', None)
        if self.strict_mtls:
            if not session:
                self.logger.warning('Strict mTLS authorization failed: missing TLS session.')
            elif getattr(session, 'srpUsername', None):
                self.logger.warning('Strict mTLS authorization failed: SRP authentication is not permitted.')
            elif not getattr(session, 'clientCertChain', None):
                self.logger.warning('Strict mTLS authorization failed: missing client certificate.')
            else:
                if required_role == 'birth':
                    trust_bundle = self.birth_trust
                elif required_role == 'operational':
                    trust_bundle = self.operational_trust
                else:
                    trust_bundle = None

                if trust_bundle is None:
                    self.logger.warning('Strict mTLS authorization failed: no trust bundle for role %s.', required_role)
                else:
                    ok, reason = verify_client_cert_chain(
                        session.clientCertChain, trust_bundle, logger=self.logger
                    )
                    if ok:
                        self.logger.info('Client X.509 SHA1 fingerprint: {0}'.format(session.clientCertChain.getFingerprint()))
                        authenticated = True
                    else:
                        self.logger.warning(
                            'Strict mTLS endpoint authorization failed (path=%s, required_role=%s): %s',
                            self.path,
                            required_role,
                            reason,
                        )
        elif session and (session.clientCertChain or session.srpUsername):
            if session.clientCertChain:
                self.logger.info('Client X.509 SHA1 fingerprint: {0}'.format(session.clientCertChain.getFingerprint()))
                # cert_bin = b64_encode(self.logger, self.connection.session.clientCertChain.__dict__['x509List'][0].writeBytes())
                # serial = cert_eku_get(self.logger, cert_bin)
            else:
                self.logger.info('Client SRP username: {0}'.format(session.srpUsername))
            authenticated = True
        self.logger.debug('ESTSrvHandler._auth_check() ended with: {0}'.format(authenticated))
        return authenticated

    def _cacerts_split(self, ca_certs):
        """ split ca_certs """
        self.logger.debug('ESTSrvHandler._cacerts_split()')
        ca_certs_list = []
        if ca_certs:
            cert = ""
            for line in ca_certs.splitlines(True):
                cert += line
                if '-----END CERTIFICATE-----' in line:
                    ca_certs_list.append(cert)
                    cert = ""
        self.logger.debug('ESTSrvHandler._cacerts_split() ended with: {0} certs'.format(len(ca_certs_list)))
        return ca_certs_list

    def _cacerts_dump(self, ca_list):
        """ dump certs to file """
        self.logger.debug('ESTSrvHandler._cacerts_dump()')
        ca_file_names = []
        if isinstance(ca_list, list):
            for cert in ca_list:
                fso = tempfile.NamedTemporaryFile(mode='w+', delete=False)
                fso.write(cert)
                fso.close()
                ca_file_names.append(fso.name)
        self.logger.debug('ESTSrvHandler._cacerts_dump() ended with: {0} certs'.format(len(ca_file_names)))
        return ca_file_names

    def _cert_enroll(self, csr):
        """ enroll cert """
        self.logger.debug('ESTSrvHandler._cert_enroll()')
        cert_pkcs7 = None
        if csr:
            try:
                ca_handler = self.cahandler(self.cfg_file, self.logger)
                if self.strict_mtls:
                    ca_handler.strict_mtls = True
                    if self.operational_trust is not None:
                        ca_handler.operational_trust = self.operational_trust
                    if self.validated_cacerts_pem is not None:
                        ca_handler.validated_cacerts_pem = self.validated_cacerts_pem
                    if self.validated_signing_ca is not None:
                        ca_handler.validated_signing_ca = self.validated_signing_ca
                    if self.validated_signing_key is not None:
                        ca_handler.validated_signing_key = self.validated_signing_key
                    if self.validated_cahandler_cfg is not None:
                        ca_handler.validated_cahandler_cfg = self.validated_cahandler_cfg
                else:
                    ca_handler.strict_mtls = False
                with ca_handler:
                    # get certs
                    (error, cert, _poll_identifier) = ca_handler.enroll(csr)
                    if not error and cert:
                        cert_pkcs7 = self._pkcs7_convert(cert, pkcs7_clean=True)
                        if not cert_pkcs7:
                            error = 'PKCS#7 conversion failed'
                            cert_pkcs7 = None
                            self.logger.error(
                                'ESTSrvHandler._cert_enroll(): PKCS#7 conversion failed after certificate issuance; returning server error'
                            )
                    else:
                        if not cert:
                            error = error or 'No error but no cert returned'
                        self.logger.error('ESTSrvHandler._cert_enroll(): {0}'.format(error))
            except BaseException as err_:
                error = str(err_)
                cert_pkcs7 = None
                self.logger.error('ESTSrvHandler._cert_enroll() failed: {0}'.format(error))

        else:
            error = 'no CSR submittted'
            self.logger.error('ESTSrvHandler._cert_enroll(): no csr submitted')

        self.logger.debug('ESTSrvHandler._cert_enroll() ended with: {0}'.format(bool(cert_pkcs7)))
        return (error, cert_pkcs7)

    def _config_load(self):
        """ load config from file """
        self.logger.debug('ESTSrvHandler._config_load()')
        config_dic = config_load(self.logger, cfg_file=self.cfg_file)

        if 'DEFAULT' in config_dic and 'openssl_bin' in config_dic['DEFAULT']:
            self.openssl_bin = config_dic['DEFAULT']['openssl_bin']
        else:
            self.openssl_bin = 'openssl'

        if self.strict_mtls:
            if self.cahandler is None:
                if 'CAhandler' not in config_dic or 'handler_file' not in config_dic['CAhandler']:
                    self.logger.error('ESTSrvHandler._config_load(): CAhandler configuration missing in strict mTLS mode')
                    raise ValueError('Strict mTLS requires [CAhandler] handler_file configuration.')
                handler_module_name = ca_handler_get(self.logger, config_dic['CAhandler']['handler_file'])
                ca_handler_module = importlib.import_module(handler_module_name)
                self.cahandler = ca_handler_module.CAhandler
        elif 'CAhandler' in config_dic and 'handler_file' in config_dic['CAhandler']:
            try:
                ca_handler_module = importlib.import_module(ca_handler_get(self.logger, config_dic['CAhandler']['handler_file']))
            except BaseException as err_:
                self.logger.error('ESTSrvHandler._config_load(): CAhandler {0} could not get loaded. with error: {1}\nLoading default hander...'.format(config_dic['CAhandler']['handler_file'], err_))
                try:
                    ca_handler_module = importlib.import_module('est_proxy.ca_handler')
                except BaseException:
                    self.logger.error('ESTSrvHandler._config_load():  Loading default handler failed.')
                    ca_handler_module = None
            if ca_handler_module:
                self.cahandler = ca_handler_module.CAhandler
        else:
            if 'CAhandler' in config_dic:
                try:
                    ca_handler_module = importlib.import_module('est_proxy.ca_handler')
                except BaseException as err_:
                    self.logger.error('ESTSrvHandler._config_load(): default CAhandler could not get loaded. err: {0}'.format(err_))
                    ca_handler_module = None
            else:
                self.logger.error('ESTSrvHandler._config_load(): CAhandler configuration missing in config file')
                ca_handler_module = None
            if ca_handler_module:
                self.cahandler = ca_handler_module.CAhandler

        self.logger.debug('ca_handler: {0}'.format(self.cahandler))
        self.logger.debug('ESTSrvHandler._config_load() ended')

    def _pkcs7_clean(self, pkcs7_struc):
        """ remove cert header and footer """
        self.logger.debug('ESTSrvHandler._pkcs7_clean()')
        if isinstance(pkcs7_struc, bytes):
            pkcs7_struc = pkcs7_struc.decode('utf-8')
        if pkcs7_struc and isinstance(pkcs7_struc, str):
            # remove pkcs7 start end end tags
            pkcs7_struc = pkcs7_struc.replace('-----BEGIN PKCS7-----\n', '')
            # do not remove CR from end tag as it must be part of the content
            pkcs7_struc = pkcs7_struc.replace('-----END PKCS7-----', '').rstrip()
        return pkcs7_struc

    def _pkcs7_convert(self, ca_certs, pkcs7_clean=True):
        """ convert to pkcs#7 """
        self.logger.debug('ESTSrvHandler._pkcs7_convert()')

        pkcs7_struc = None
        if ca_certs:
            # split pem-chain into certs
            ca_list = self._cacerts_split(ca_certs)
            # dump certs into temporary files
            file_names = self._cacerts_dump(ca_list) or []
            pkcs7_file = None

            try:
                if self.openssl_bin and file_names:
                    fso = tempfile.NamedTemporaryFile(mode='w+', delete=False)
                    pkcs7_file = fso.name
                    fso.close()

                    # create command-line to convert
                    openssl_cmd = self._opensslcmd_build(file_names, pkcs7_file)

                    # run command and capture return code
                    rcode = subprocess.call(openssl_cmd)
                    if rcode != 0:
                        self.logger.error('ESTSrvHandler._pkcs7_convert(): openssl exited with status {0}'.format(rcode))
                    else:
                        with open(pkcs7_file, 'r', encoding='utf-8') as fso:
                            raw_pkcs7 = fso.read()
                        if not raw_pkcs7 or not raw_pkcs7.strip():
                            self.logger.error('ESTSrvHandler._pkcs7_convert(): empty PKCS#7 output')
                        elif ('-----BEGIN' in raw_pkcs7 or '-----END' in raw_pkcs7) and (
                            '-----BEGIN PKCS7-----' not in raw_pkcs7 or '-----END PKCS7-----' not in raw_pkcs7
                        ):
                            self.logger.error('ESTSrvHandler._pkcs7_convert(): malformed PKCS#7 PEM markers')
                        else:
                            cleaned = self._pkcs7_clean(raw_pkcs7)
                            try:
                                der_bytes = base64.b64decode(''.join(cleaned.split()), validate=True)
                                certs = pkcs7.load_der_pkcs7_certificates(der_bytes)
                                if not certs:
                                    self.logger.error('ESTSrvHandler._pkcs7_convert(): PKCS#7 output contains no certificates')
                                else:
                                    pkcs7_struc = cleaned if pkcs7_clean else raw_pkcs7
                            except Exception as err_:
                                self.logger.error('ESTSrvHandler._pkcs7_convert(): malformed PKCS#7 payload: {0}'.format(err_))
            except BaseException as err_:
                self.logger.error('ESTSrvHandler._pkcs7_convert() failed: {0}'.format(err_))
                pkcs7_struc = None
            finally:
                if pkcs7_file:
                    file_names.append(pkcs7_file)
                if file_names:
                    self._tmpfiles_clean(file_names)

        return pkcs7_struc

    def _tmpfiles_clean(self, file_name_list):
        """ clean files """
        self.logger.debug('ESTSrvHandler._tmpfiles_clean()')
        for file_name in file_name_list:
            try:
                os.remove(file_name)
            except BaseException as err:
                self.logger.error('ESTSrvHandler._tmpfiles_clean() failed for {0} with error: {1}'.format(file_name, err))

    def _opensslcmd_build(self, file_name_list, pkcs7_file):
        """ build ssl cmd """
        # convert to list if string or byte
        if isinstance(file_name_list, str):
            file_name_list = [file_name_list]
        elif isinstance(file_name_list, bytes):
            file_name_list = [file_name_list.decode('utf-8')]
        # create list of openssl parameters
        cmd_list = [self.openssl_bin, 'crl2pkcs7', '-nocrl', '-out', pkcs7_file]
        for file_name in file_name_list:
            cmd_list.extend(['--certfile', file_name])
        return cmd_list

    def _set_response(self, code=404, content_type='text/html', clength=0, encoding=None):
        """ set response method """
        self.send_response(code)
        if content_type:
            self.send_header('Content-Type', content_type)
        if encoding:
            self.send_header('Content-Transfer-Encoding', encoding)
        if clength:
            self.send_header('Content-Length', clength)
        self.send_header('Connection', 'close')
        self.end_headers()

    def _get_process(self):
        """ main method to process get requests """
        self.logger.debug('ESTSrvHandler._get_process %s', self.path)
        content = None
        content_length = 0
        encoding = None

        if self.path == '/.well-known/est/cacerts':
            if self.strict_mtls and not self._auth_check(required_role='operational'):
                code = 401
                content_type = 'text/html'
                content = 'The server was unable to authorize the request.\n'
            else:
                code = 200
                ca_certs = self._cacerts_get()
                if ca_certs:
                    code = 200
                    content_type = 'application/pkcs7-mime'
                    content = ca_certs
                    encoding = 'base64'
                else:
                    code = 500
                    content_type = 'text/html'
        else:
            code = 400
            content_type = 'text/html'
            content = 'An unknown error has occured.'

        if content:
            content_length = len(str(content))
            content = content.encode('utf8')

        return(code, content_type, content_length, encoding, content)

    def _post_process(self, data):
        """ main method to process post requests """
        self.logger.debug('ESTSrvHandler._post_process %s', self.path)
        content = None
        content_length = 0
        content_type = None
        encoding = None
        code = 400

        # check if connection is poperly authenticated
        if self.strict_mtls:
            if self.path == '/.well-known/est/simpleenroll':
                required_role = 'birth'
            elif self.path == '/.well-known/est/simplereenroll':
                required_role = 'operational'
            else:
                required_role = None
            connection_authenticated = self._auth_check(required_role=required_role)
        else:
            connection_authenticated = self._auth_check()

        if connection_authenticated:
            if data and (self.path == '/.well-known/est/simpleenroll' or self.path == '/.well-known/est/simplereenroll'):
                if self.strict_mtls:
                    csr_ok, csr_err = validate_csr_and_identity(
                        data, self.connection.session.clientCertChain, logger=self.logger
                    )
                    if not csr_ok:
                        code = 400
                        content = 'CSR validation failed: {0}\n'.format(csr_err)
                        content_length = len(str(content))
                        content = content.encode('utf8')
                        return (code, content_type, content_length, encoding, content)
                # enroll certificate
                (error, cert) = self._cert_enroll(data)
                if not error and cert:
                    code = 200
                    content_type = 'application/pkcs7-mime; smime-type=certs-only'
                    content = cert
                    encoding = 'base64'
                else:
                    code = 500
            else:
                code = 400
                if data:
                    content = 'An unknown error has occured.\n'
                else:
                    content = 'No data had been send.\n'
        else:
            code = 401
            content = 'The server was unable to authorize the request.\n'

        if content:
            content_length = len(str(content))
            content = content.encode('utf8')

        return(code, content_type, content_length, encoding, content)

    # pylint: disable=C0103
    def do_GET(self):
        """ this is a http get """
        self.logger.debug('ESTSrvHandler.do_GET %s path: %s', self.client_address, self.path)
        # process request
        (code, content_type, content_length, encoding, content) = self._get_process()
        # write response
        self._set_response(code, content_type, content_length, encoding)
        if content:
            self.wfile.write(content)

    def do_POST(self):
        """ this is a http post """
        self.logger.debug('ESTSrvHandler.do_POST %s path: %s', self.client_address, self.path)

        if "Content-Length" in self.headers:
            #  gets the size of data
            content_length = int(self.headers['Content-Length'])
            if content_length > 0:
                # gets the data itself
                post_data = self.rfile.read(content_length)
            else:
                post_data = None

        elif "chunked" in self.headers.get("Transfer-Encoding", ""):
            self.logger.debug('ESTSrvHandler.do_POST() chunk encoding detected...')
            post_data = b''
            # i had to implement my on chunk method as i had problems to read the data end
            # send by globalsign estclient
            # two loops - outer loop looks for a content lenght 0
            #           - inner loop looks for b'' indicating a chunk end
            while True:
                line = self.rfile.readline().strip()
                # first line in a sequence is usually the content length in hex followed by data
                chunk_length = int(line, 16)
                self.logger.debug('ESTSrvHandler.do_POST() chunk with length of {0} detected.'.format(chunk_length))
                while True:
                    # read data line by line and look for b'' indicateing chunk end
                    line = self.rfile.readline().strip()
                    if line != b'':
                        post_data += line
                    else:
                        self.logger.debug('ESTSrvHandler.do_POST() chunk end detected.')
                        break
                # Finally, a chunk size of 0 is an end indication
                if chunk_length == 0:
                    self.logger.debug('ESTSrvHandler.do_POST() end sequence detected.')
                    break

        (code, content_type, content_length, encoding, content) = self._post_process(post_data)

        # write response
        self._set_response(code, content_type, content_length, encoding)
        if content:
            self.wfile.write(content)

        #self._set_response()
        #self.wfile.write("POST request for {}".format(self.path).encode('utf-8'))
