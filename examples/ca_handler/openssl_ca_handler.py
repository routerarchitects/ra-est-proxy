#!/usr/bin/python
# -*- coding: utf-8 -*-
""" handler for an openssl ca """
from __future__ import print_function
from datetime import timedelta
import os
import json
import base64
import uuid
import re
from OpenSSL import crypto
# pylint: disable=E0401
from est_proxy.helper import config_load, build_pem_file, uts_now, uts_to_date_utc, b64_url_recode, cert_serial_get, convert_string_to_byte, convert_byte_to_string, csr_cn_get, csr_san_get
from est_proxy.mtls import TrustBundle, validate_signing_ca_objects, validate_cacerts_bundle

class CAhandler(object):
    """ CA  handler """

    def __init__(self, cfg_file=None, logger=None):
        self.cfg_file = cfg_file
        self.logger = logger
        self.issuer_dict = {
            'issuing_ca_key' : None,
            'issuing_ca_cert' : None,
            'issuing_ca_crl'  : None,
        }
        self.ca_cert_chain_list = []
        self.cert_validity_days = 365
        self.openssl_conf = None
        self.cert_save_path = None
        self.save_cert_as_hex = False
        self.whitelist = []
        self.blacklist = []
        self.strict_mtls = True
        self.operational_trust = None
        self.validated_cacerts_pem = None
        self.validated_signing_ca = None
        self.validated_signing_key = None
        self.validated_cahandler_cfg = None

    def __enter__(self):
        """ Makes ACMEHandler a Context Manager """
        if not self.issuer_dict['issuing_ca_key']:
            self._config_load()
        return self

    def __exit__(self, *args):
        """ cose the connection at the end of the context """

    def _validate_effective_cert_extensions(self, cert):
        """Validate effective X.509 extensions on an operational certificate before signing."""
        ext_count = cert.get_extension_count()
        if not isinstance(ext_count, int):
            return

        ext_map = {}
        for idx in range(ext_count):
            ext = cert.get_extension(idx)
            ext_name = convert_byte_to_string(ext.get_short_name())
            if ext_name in ext_map:
                raise ValueError('Duplicate certificate extension: {0}'.format(ext_name))
            ext_map[ext_name] = str(ext)

        bc_val = ext_map.get('basicConstraints')
        if not bc_val or 'CA:TRUE' in bc_val or 'CA:FALSE' not in bc_val:
            raise ValueError('Unsafe operational certificate profile: BasicConstraints must be CA:FALSE')

        ku_val = ext_map.get('keyUsage')
        if not ku_val:
            raise ValueError('Unsafe operational certificate profile: KeyUsage is required')
        if 'Certificate Sign' in ku_val or 'CRL Sign' in ku_val:
            raise ValueError('Unsafe operational certificate profile: KeyUsage must not include keyCertSign or cRLSign')
        if 'Digital Signature' not in ku_val:
            raise ValueError('Unsafe operational certificate profile: KeyUsage must include digitalSignature')

        eku_val = ext_map.get('extendedKeyUsage')
        if not eku_val or 'TLS Web Client Authentication' not in eku_val:
            raise ValueError('Unsafe operational certificate profile: ExtendedKeyUsage must include clientAuth')

        if 'subjectKeyIdentifier' not in ext_map or 'authorityKeyIdentifier' not in ext_map:
            raise ValueError('Unsafe operational certificate profile: SKI and AKI extensions are required')

    def _ca_load(self):
        """ load ca key and cert """
        self.logger.debug('CAhandler._ca_load()')
        if self.strict_mtls and self.validated_signing_ca is not None and self.validated_signing_key is not None:
            self.logger.debug('CAhandler._ca_load() using startup-validated signing material')
            return(self.validated_signing_key, self.validated_signing_ca)
        ca_key = None
        ca_cert = None
        # open key and cert
        if 'issuing_ca_key' in self.issuer_dict:
            if os.path.exists(self.issuer_dict['issuing_ca_key']):
                if 'passphrase' in self.issuer_dict and self.issuer_dict['passphrase'] is not None:
                    passphrase_bytes = (
                        self.issuer_dict['passphrase'].encode('utf-8')
                        if isinstance(self.issuer_dict['passphrase'], str)
                        else self.issuer_dict['passphrase']
                    )
                    try:
                        with open(self.issuer_dict['issuing_ca_key'], 'r', encoding='utf-8') as fso:
                            ca_key = crypto.load_privatekey(crypto.FILETYPE_PEM, fso.read(), passphrase_bytes)
                    except crypto.Error:
                        self.logger.error('CAhandler._ca_load() failed to load encrypted issuing_ca_key (invalid key or passphrase)')
                else:
                    with open(self.issuer_dict['issuing_ca_key'], 'r', encoding='utf-8') as fso:
                        ca_key = crypto.load_privatekey(crypto.FILETYPE_PEM, fso.read())
        if 'issuing_ca_cert' in self.issuer_dict:
            if os.path.exists(self.issuer_dict['issuing_ca_cert']):
                with open(self.issuer_dict['issuing_ca_cert'], 'r') as fso:
                    ca_cert = crypto.load_certificate(crypto.FILETYPE_PEM, fso.read())
        self.logger.debug('CAhandler._ca_load() ended')
        return(ca_key, ca_cert)

    def _certificate_chain_verify(self, cert, ca_cert):
        """ verify certificate chain """
        self.logger.debug('CAhandler._certificate_chain_verify()')

        error = None
        pem_file = build_pem_file(self.logger, None, b64_url_recode(self.logger, cert), True)

        try:
            cert = crypto.load_certificate(crypto.FILETYPE_PEM, pem_file)
        except BaseException as err_:
            cert = None
            error = err_

        if not error:
            #Create a certificate store and add ca cert(s)
            try:
                store = crypto.X509Store()
                store.add_cert(ca_cert)
            except BaseException:
                error = 'issuing certificate could not be added to trust-store'

            if not error:
                # add ca chain to truststore
                for cert_name in self.ca_cert_chain_list:
                    try:
                        with open(cert_name, 'r') as fso:
                            cain_cert = crypto.load_certificate(crypto.FILETYPE_PEM, fso.read())
                        store.add_cert(cain_cert)
                    except BaseException:
                        error = 'certificate {0} could not be added to trust store'.format(cert_name)

            if not error:
                # Create a certificate context using the store and the downloaded certificate
                store_ctx = crypto.X509StoreContext(store, cert)
                # Verify the certificate, returns None if it can validate the certificate
                try:
                    # pylint: disable=E1111
                    result = store_ctx.verify_certificate()
                except BaseException as err_:
                    result = str(err_)
            else:
                result = error
        else:
            result = 'certificate could not get parsed'

        self.logger.debug('CAhandler._certificate_chain_verify() ended with {0}'.format(result))
        return result

    def _certificate_extensions_add(self, cert_extension_dic, cert, ca_cert):
        """ verify certificate chain """
        self.logger.debug('CAhandler._certificate_extensions_add()')

        _tmp_list = []
        # add extensins from config file
        for extension in cert_extension_dic:
            self.logger.debug('adding extension: {0}: {1}: {2}'.format(extension, cert_extension_dic[extension]['critical'], cert_extension_dic[extension]['value']))
            if extension == 'subjectKeyIdentifier':
                self.logger.info('_certificate_extensions_add(): subjectKeyIdentifier')
                _tmp_list.append(crypto.X509Extension(convert_string_to_byte(extension), critical=cert_extension_dic[extension]['critical'], value=convert_string_to_byte(cert_extension_dic[extension]['value']), subject=cert))
            elif 'subject' in cert_extension_dic[extension]:
                self.logger.info('_certificate_extensions_add(): subject')
                _tmp_list.append(crypto.X509Extension(convert_string_to_byte(extension), critical=cert_extension_dic[extension]['critical'], value=convert_string_to_byte(cert_extension_dic[extension]['value']), subject=cert))
            elif 'issuer' in cert_extension_dic[extension]:
                self.logger.info('_certificate_extensions_add(): issuer')
                _tmp_list.append(crypto.X509Extension(convert_string_to_byte(extension), critical=cert_extension_dic[extension]['critical'], value=convert_string_to_byte(cert_extension_dic[extension]['value']), issuer=ca_cert))
            else:
                _tmp_list.append(crypto.X509Extension(type_name=convert_string_to_byte(extension), critical=cert_extension_dic[extension]['critical'], value=convert_string_to_byte(cert_extension_dic[extension]['value'])))

        self.logger.debug('CAhandler._certificate_extensions_add() ended')
        return _tmp_list

    def _certificate_extensions_load(self):
        """ verify certificate chain """
        self.logger.debug('CAhandler._certificate_extensions_load()')

        file_dic = dict(config_load(self.logger, cfg_file=self.openssl_conf))

        cert_extention_dic = {}
        if 'extensions' in file_dic:
            for extension in file_dic['extensions']:

                cert_extention_dic[extension] = {}
                parameters = file_dic['extensions'][extension].split(',')

                # set crititcal task if applicable
                if parameters[0] == 'critical':
                    cert_extention_dic[extension]['critical'] = bool(parameters.pop(0))
                else:
                    cert_extention_dic[extension]['critical'] = False

                # remove leading blank from first element
                parameters[0] = parameters[0].lstrip()

                # check if we have an issuer option (if so remove it and mark it as to be set)
                if 'issuer:' in parameters[-1]:
                    cert_extention_dic[extension]['issuer'] = bool(parameters.pop(-1))

                # check if we have an issuer option (if so remove it and mark it as to be set)
                if 'subject:' in parameters[-1]:
                    cert_extention_dic[extension]['subject'] = bool(parameters.pop(-1))

                # combine the remaining items and put them in as values
                cert_extention_dic[extension]['value'] = ','.join(parameters)

        self.logger.debug('CAhandler._certificate_extensions_load() ended')
        return cert_extention_dic

    def _certificate_store(self, cert):
        """ store certificate on disk """
        self.logger.debug('CAhandler._certificate_store()')
        serial = cert.get_serial_number()
        # save cert if needed
        if self.cert_save_path and self.cert_save_path is not None:
            # create cert-store dir if not existing
            if not os.path.isdir(self.cert_save_path):
                self.logger.debug('create certsavedir {0}'.format(self.cert_save_path))
                os.mkdir(self.cert_save_path)

            # determine filename
            if self.save_cert_as_hex:
                self.logger.info('convert serial to hex: {0}: {1}'.format(serial, '{:X}'.format(serial)))
                cert_file = '{:X}'.format(serial)
            else:
                cert_file = str(serial)
            with open('{0}/{1}.pem'.format(self.cert_save_path, cert_file), 'wb') as fso:
                fso.write(crypto.dump_certificate(crypto.FILETYPE_PEM, cert))
        else:
            self.logger.error('CAhandler._certificate_store() handler configuration incomplete: cert_save_path is missing')

        self.logger.debug('CAhandler._certificate_store() ended')

    def _config_check(self):
        """ check config for consitency """
        self.logger.debug('CAhandler._config_check()')
        error = None
        in_memory_strict = (
            self.strict_mtls
            and self.validated_signing_ca is not None
            and self.validated_signing_key is not None
        )
        if not in_memory_strict:
            if 'issuing_ca_key' in self.issuer_dict and self.issuer_dict['issuing_ca_key']:
                if not os.path.exists(self.issuer_dict['issuing_ca_key']):
                    error = 'issuing_ca_key {0} does not exist'.format(self.issuer_dict['issuing_ca_key'])
            else:
                error = 'issuing_ca_key not specfied in config_file'

            if not error:
                if 'issuing_ca_cert' in self.issuer_dict and self.issuer_dict['issuing_ca_cert']:
                    if not os.path.exists(self.issuer_dict['issuing_ca_cert']):
                        error = 'issuing_ca_cert {0} does not exist'.format(self.issuer_dict['issuing_ca_cert'])
                else:
                    error = 'issuing_ca_cert must be specified in config file'

        if not error and not in_memory_strict:
            if 'issuing_ca_crl' in self.issuer_dict and self.issuer_dict['issuing_ca_crl']:
                if not os.path.exists(self.issuer_dict['issuing_ca_crl']):
                    error = 'issuing_ca_crl {0} does not exist'.format(self.issuer_dict['issuing_ca_crl'])
            else:
                error = 'issuing_ca_crl must be specified in config file'

        if not error:
            if self.cert_save_path:
                if not os.path.exists(self.cert_save_path):
                    error = 'cert_save_path {0} does not exist'.format(self.cert_save_path)
            else:
                error = 'cert_save_path must be specified in config file'

        if not error:
            if self.openssl_conf:
                if not os.path.exists(self.openssl_conf):
                    error = 'openssl_conf {0} does not exist'.format(self.openssl_conf)

        if not error and not in_memory_strict and not self.ca_cert_chain_list:
            error = 'ca_cert_chain_list must be specified in config file'

        if error:
            self.logger.error('CAhandler config error: {0}'.format(error))

        self.logger.debug('CAhandler._config_check() ended'.format())
        return error

    def _config_load(self):
        """" load config from file """
        self.logger.debug('CAhandler._config_load()')
        if self.strict_mtls and self.validated_cahandler_cfg is not None:
            ca_cfg = self.validated_cahandler_cfg
            config_dic = None
        else:
            config_dic = config_load(self.logger, cfg_file=self.cfg_file)
            ca_cfg = config_dic['CAhandler']
        if 'issuing_ca_key' in ca_cfg:
            self.issuer_dict['issuing_ca_key'] = ca_cfg['issuing_ca_key']
        if 'issuing_ca_cert' in ca_cfg:
            self.issuer_dict['issuing_ca_cert'] = ca_cfg['issuing_ca_cert']
        if 'issuing_ca_key_passphrase' in ca_cfg:
            self.issuer_dict['passphrase'] = ca_cfg['issuing_ca_key_passphrase']
        if 'ca_cert_chain_list' in ca_cfg:
            self.ca_cert_chain_list = json.loads(ca_cfg['ca_cert_chain_list'])
        if 'cert_validity_days' in ca_cfg:
            self.cert_validity_days = int(ca_cfg['cert_validity_days'])
        if 'cert_save_path' in ca_cfg:
            self.cert_save_path = ca_cfg['cert_save_path']
        if 'issuing_ca_crl' in ca_cfg:
            self.issuer_dict['issuing_ca_crl'] = ca_cfg['issuing_ca_crl']
        # convert passphrase
        if 'passphrase' in self.issuer_dict and isinstance(self.issuer_dict['passphrase'], str):
            self.issuer_dict['passphrase'] = self.issuer_dict['passphrase'].encode('utf-8')
        if 'openssl_conf' in ca_cfg:
            self.openssl_conf = ca_cfg['openssl_conf']
        if 'whitelist' in ca_cfg:
            self.whitelist = json.loads(ca_cfg['whitelist'])
        if 'blacklist' in ca_cfg:
            self.blacklist = json.loads(ca_cfg['blacklist'])
        if config_dic is not None:
            self.save_cert_as_hex = config_dic.getboolean('CAhandler', 'save_cert_as_hex', fallback=False)
        else:
            raw_hex = str(ca_cfg.get('save_cert_as_hex', 'false')).strip().lower()
            self.save_cert_as_hex = raw_hex in ('1', 'true', 'yes', 'on')
        if self.operational_trust is None and self.validated_signing_ca is None and config_dic is not None:
            if 'Daemon' in config_dic and 'strict_mtls' in config_dic['Daemon']:
                self.strict_mtls = config_dic.getboolean('Daemon', 'strict_mtls')
            else:
                self.strict_mtls = True
        if self.strict_mtls and self.operational_trust is None and config_dic is not None and 'Daemon' in config_dic:
            op_trust_file = config_dic.get(
                'Daemon',
                'operational_trust_file',
                fallback='/usr/local/est_proxy/data/certs/operational-trust.pem',
            )
            op_crl_file = config_dic.get('Daemon', 'operational_crl_file', fallback=None)
            self.operational_trust = TrustBundle.from_pem_file(
                op_trust_file, crl_path=op_crl_file, logger=self.logger
            )
        self.logger.debug('CAhandler._config_load() ended')

    def _crl_check(self, crl, serial):
        """ check if CRL already contains serial """
        self.logger.debug('CAhandler._crl_check()')
        sn_match = False

        # convert to lower case
        if isinstance(serial, str):
            serial = serial.lower()

        serial = convert_string_to_byte(serial)
        if crl and serial:
            crl_list = crl.get_revoked()
            if crl_list:
                for rev in crl_list:
                    if serial == rev.get_serial().lower():
                        sn_match = True
                        break
        self.logger.debug('CAhandler._crl_check() with:{0}'.format(sn_match))
        return sn_match

    def _csr_check(self, csr):
        """ check CSR against definied whitelists """
        self.logger.debug('CAhandler._csr_check()')

        if self.whitelist or self.blacklist:
            result = False
            # get sans and build a list
            _san_list = csr_san_get(self.logger, csr)

            san_list = []
            check_list = []

            for san in _san_list:
                try:
                    # SAN list must be modified/filtered)
                    (_san_type, san_value) = san.lower().split(':')
                    san_list.append(san_value)
                except BaseException:
                    # force check to fail as something went wrong during parsing
                    check_list.append(False)
                    self.logger.debug('san_list parsing failed at entry: {0}'.format(san))

            # get common name and atttach it to san_list
            cn_ = csr_cn_get(self.logger, csr)
            if cn_:
                cn_ = cn_.lower()
                if cn_ not in san_list:
                    # append cn to san_list
                    self.logger.debug('append cn to san_list')
                    san_list.append(cn_)

            # go over the san list and check each entry
            for san in san_list:
                check_list.append(self._string_wlbl_check(san, self.whitelist, self.blacklist))

            if check_list:
                # cover a cornercase with empty checklist (no san, no cn)
                if False in check_list:
                    result = False
                else:
                    result = True

        else:
            result = True

        self.logger.debug('CAhandler._csr_check() ended with: {0}'.format(result))
        return result

    def _list_check(self, entry, list_, toggle=False):
        """ check string against list """
        self.logger.debug('CAhandler._list_check({0}:{1})'.format(entry, toggle))
        self.logger.debug('check against list: {0}'.format(list_))

        # default setting
        check_result = False

        if entry:
            if list_:
                for regex in list_:
                    regex_compiled = re.compile(regex)
                    if bool(regex_compiled.search(entry)):
                        # parameter is in set flag accordingly and stop loop
                        check_result = True
            else:
                # empty list, flip parameter to make the check successful
                check_result = True

        if toggle:
            # toggle result if this is a blacklist
            check_result = not check_result

        self.logger.debug('CAhandler._list_check() ended with: {0}'.format(check_result))
        return check_result

    def _pemcertchain_generate(self, ee_cert, issuer_cert):
        """ build pem chain """
        self.logger.debug('CAhandler._pemcertchain_generate()')

        if issuer_cert:
            pem_chain = '{0}{1}'.format(ee_cert, issuer_cert)
        else:
            pem_chain = ee_cert
        for cert in self.ca_cert_chain_list:
            if os.path.exists(cert):
                with open(cert, 'r') as fso:
                    cert_pem = fso.read()
                pem_chain = '{0}{1}'.format(pem_chain, cert_pem)

        self.logger.debug('CAhandler._pemcertchain_generate() ended')
        return pem_chain

    def _string_wlbl_check(self, entry, white_list, black_list):
        """ check single against whitelist and blacklist """
        self.logger.debug('CAhandler._string_wlbl_check({0})'.format(entry))

        # default setting
        chk_result = False

        # check if entry is in white_list
        wl_check = self._list_check(entry, white_list)
        if wl_check:
            self.logger.debug('{0} in white_list'.format(entry))
            if black_list:
                # we need to check blacklist if there is a blacklist and wl check passed
                if self._list_check(entry, black_list):
                    self.logger.debug('{0} in black_list'.format(entry))
                else:
                    self.logger.debug('{0} not in black_list'.format(entry))
                    chk_result = True
            else:
                chk_result = wl_check
        else:
            self.logger.debug('{0} not in white_list'.format(entry))

        self.logger.debug('CAhandler._string_wlbl_check({0}) ended with: {1}'.format(entry, chk_result))
        return chk_result

    def ca_certs_get(self):
        """ get ca certificates """
        self.logger.debug('CAhandler.ca_certs_get()')

        if self.strict_mtls:
            if self.operational_trust is None:
                self.logger.error('CAhandler.ca_certs_get() failed: strict mTLS validation context is unavailable')
                return None
            if self.validated_cacerts_pem is not None:
                if self.validated_signing_ca is not None and self.validated_signing_key is not None:
                    try:
                        validate_signing_ca_objects(
                            self.validated_signing_ca,
                            self.validated_signing_key,
                            self.operational_trust,
                            signing_ca_label=self.issuer_dict.get('issuing_ca_cert') or 'issuing_ca_cert',
                            logger=self.logger,
                            cacerts_pem=self.validated_cacerts_pem,
                        )
                    except BaseException as err:
                        self.logger.error('CAhandler.ca_certs_get() signing hierarchy validation failed: {0}'.format(err))
                        return None
                return self.validated_cacerts_pem
            try:
                (ca_key, ca_cert) = self._ca_load()
                cacerts_pem = validate_cacerts_bundle(
                    self.issuer_dict.get('issuing_ca_cert'),
                    self.ca_cert_chain_list,
                    self.operational_trust,
                    logger=self.logger,
                    signing_ca_ossl=ca_cert,
                )
                validate_signing_ca_objects(
                    ca_cert,
                    ca_key,
                    self.operational_trust,
                    signing_ca_label=self.issuer_dict.get('issuing_ca_cert') or 'issuing_ca_cert',
                    logger=self.logger,
                    cacerts_pem=cacerts_pem,
                )
                return cacerts_pem
            except BaseException as err:
                self.logger.error('CAhandler.ca_certs_get() validation failed: {0}'.format(err))
                return None

        # load ca cert and key
        (_ca_key, ca_cert) = self._ca_load()
        pem_chain = self._pemcertchain_generate('', convert_byte_to_string(crypto.dump_certificate(crypto.FILETYPE_PEM, ca_cert)))

        return pem_chain

    def enroll(self, csr):
        """ enroll certificate """
        self.logger.debug('CAhandler.enroll()')

        cert_pem = None

        error = self._config_check()

        if not error:
            try:
                # check CN and SAN against black/whitlist
                result = self._csr_check(csr)

                if result:
                    # prepare the CSR
                    csr = build_pem_file(self.logger, None, csr, None, True)

                    # load ca cert and key
                    (ca_key, ca_cert) = self._ca_load()

                    signing_info = None
                    if self.strict_mtls:
                        if self.operational_trust is None:
                            raise ValueError('Strict mTLS operational trust context is unavailable.')
                        signing_info = validate_signing_ca_objects(
                            ca_cert,
                            ca_key,
                            self.operational_trust,
                            signing_ca_label=self.issuer_dict.get('issuing_ca_cert') or 'issuing_ca_cert',
                            logger=self.logger,
                            cacerts_pem=self.validated_cacerts_pem,
                        )

                    # load certificate_profile (if applicable)
                    if self.openssl_conf:
                        cert_extension_dic = self._certificate_extensions_load()
                    else:
                        cert_extension_dic = []

                    # creating a rest form CSR
                    req = crypto.load_certificate_request(crypto.FILETYPE_PEM, csr)

                    # Only allow approved CSR extensions (subjectAltName) without duplicates
                    approved_csr_extensions = []
                    seen_ext_names = set()
                    for ext in req.get_extensions():
                        ext_name = convert_byte_to_string(ext.get_short_name())
                        if ext_name != 'subjectAltName':
                            raise ValueError('Unauthorized CSR extension: {0}'.format(ext_name))
                        if ext_name in seen_ext_names:
                            raise ValueError('Duplicate CSR extension: {0}'.format(ext_name))
                        seen_ext_names.add(ext_name)
                        approved_csr_extensions.append(ext)

                    # sign csr
                    cert = crypto.X509()
                    if signing_info is not None:
                        now_utc = signing_info['now_utc']
                        configured_not_after = now_utc + timedelta(days=self.cert_validity_days)
                        effective_not_after = min(configured_not_after, signing_info['earliest_not_after'])
                        if effective_not_after <= now_utc:
                            raise ValueError('Operational signing hierarchy has no positive remaining validity interval.')
                        cert.set_notBefore(now_utc.strftime('%Y%m%d%H%M%SZ').encode('ascii'))
                        cert.set_notAfter(effective_not_after.strftime('%Y%m%d%H%M%SZ').encode('ascii'))
                    else:
                        cert.gmtime_adj_notBefore(0)
                        cert.gmtime_adj_notAfter(self.cert_validity_days * 86400)
                    cert.set_issuer(ca_cert.get_subject())
                    cert.set_subject(req.get_subject())
                    cert.set_pubkey(req.get_pubkey())
                    cert.set_serial_number(uuid.uuid4().int)
                    cert.set_version(2)

                    default_extension_list = [
                        crypto.X509Extension(convert_string_to_byte('subjectKeyIdentifier'), False, convert_string_to_byte('hash'), subject=cert),
                        crypto.X509Extension(convert_string_to_byte('authorityKeyIdentifier'), False, convert_string_to_byte('keyid:always'), issuer=ca_cert),
                        crypto.X509Extension(convert_string_to_byte('basicConstraints'), True, convert_string_to_byte('CA:FALSE')),
                        crypto.X509Extension(convert_string_to_byte('extendedKeyUsage'), False, convert_string_to_byte('clientAuth,serverAuth')),
                        crypto.X509Extension(convert_string_to_byte('keyUsage'), True, convert_string_to_byte('digitalSignature,keyEncipherment')),
                    ]

                    if cert_extension_dic:
                        try:
                            profile_extensions = self._certificate_extensions_add(cert_extension_dic, cert, ca_cert)
                        except BaseException as err_:
                            self.logger.error('CAhandler.enroll() error while loading extensions form file. Use default set.\nerror: {0}'.format(err_))
                            profile_extensions = default_extension_list
                    else:
                        profile_extensions = default_extension_list

                    # Deduplicate / reject conflicting SAN between CSR and CA signing profile
                    profile_san_exts = [
                        ext for ext in profile_extensions
                        if isinstance(ext.get_short_name(), (bytes, str))
                        and convert_byte_to_string(ext.get_short_name()) == 'subjectAltName'
                    ]
                    if self.strict_mtls and profile_san_exts and not approved_csr_extensions:
                        raise ValueError('Unauthorized profile subjectAltName extension: CSR does not contain subjectAltName')
                    filtered_csr_extensions = []
                    for csr_ext in approved_csr_extensions:
                        if profile_san_exts:
                            if any(csr_ext.get_data() == prof_ext.get_data() for prof_ext in profile_san_exts):
                                continue
                            raise ValueError('Conflicting subjectAltName extensions in CSR and CA signing profile')
                        filtered_csr_extensions.append(csr_ext)

                    if filtered_csr_extensions:
                        cert.add_extensions(filtered_csr_extensions)
                    cert.add_extensions(profile_extensions)

                    self._validate_effective_cert_extensions(cert)

                    cert.sign(ca_key, 'sha256')

                    # store certifiate
                    self._certificate_store(cert)

                    # create certificate
                    cert_pem = convert_byte_to_string(crypto.dump_certificate(crypto.FILETYPE_PEM, cert))
                else:
                    error = 'urn:ietf:params:acme:badCSR'
            except BaseException as err:
                error = str(err)
                self.logger.error('CAhandler.enroll() error: {0}'.format(err))

        self.logger.debug('CAhandler.enroll() ended')
        return(error, cert_pem, None)

    def poll(self, _cert_name, poll_identifier, _csr):
        """ poll status of pending CSR and download certificates """
        self.logger.debug('CAhandler.poll()')

        error = 'Method not implemented.'
        cert_bundle = None
        cert_raw = None
        rejected = False

        self.logger.debug('CAhandler.poll() ended')
        return(error, cert_bundle, cert_raw, poll_identifier, rejected)

    def revoke(self, cert, rev_reason='unspecified', rev_date=None):
        """ revoke certificate """
        self.logger.debug('CAhandler.revoke({0}: {1})'.format(rev_reason, rev_date))
        code = None
        message = None
        detail = None

        # overwrite revocation date - we ignore what has been submitted
        rev_date = uts_to_date_utc(uts_now(), '%y%m%d%H%M%SZ')

        if 'issuing_ca_crl' in self.issuer_dict and self.issuer_dict['issuing_ca_crl']:
            # load ca cert and key
            (ca_key, ca_cert) = self._ca_load()
            # turn of chain_check due to issues in pyopenssl (check is not working if key-usage is set)
            # result = self._certificate_chain_verify(cert, ca_cert)
            result = None
            # proceed if the cert and ca-cert belong together
            if not result:
                serial = cert_serial_get(self.logger, cert)
                # serial = serial.replace('0x', '')
                if ca_key and ca_cert and serial:
                    serial = hex(serial).replace('0x', '')
                    if os.path.exists(self.issuer_dict['issuing_ca_crl']):
                        # existing CRL
                        with open(self.issuer_dict['issuing_ca_crl'], 'r') as fso:
                            crl = crypto.load_crl(crypto.FILETYPE_PEM, fso.read())
                        # check CRL already contains serial
                        sn_match = self._crl_check(crl, serial)
                    else:
                        # new CRL
                        crl = crypto.CRL()
                        sn_match = None

                    # this is the revocation operation
                    if not sn_match:
                        revoked = crypto.Revoked()
                        revoked.set_reason(convert_string_to_byte(rev_reason))
                        revoked.set_serial(convert_string_to_byte(serial))
                        revoked.set_rev_date(convert_string_to_byte(rev_date))
                        crl.add_revoked(revoked)
                        # save CRL
                        crl_text = crl.export(ca_cert, ca_key, crypto.FILETYPE_PEM, 7, convert_string_to_byte('sha256'))
                        with open(self.issuer_dict['issuing_ca_crl'], 'wb') as fso:
                            fso.write(crl_text)
                        code = 200
                    else:
                        code = 400
                        message = 'urn:ietf:params:acme:error:alreadyRevoked'
                        detail = 'Certificate has already been revoked'
                else:
                    code = 400
                    message = 'urn:ietf:params:acme:error:serverInternal'
                    detail = 'configuration error'
            else:
                code = 400
                message = 'urn:ietf:params:acme:error:serverInternal'
                detail = result
        else:
            code = 400
            message = 'urn:ietf:params:acme:error:serverInternal'
            detail = 'Unsupported operation'

        self.logger.debug('CAhandler.revoke() ended')
        return(code, message, detail)

    def trigger(self, _payload):
        """ process trigger message and return certificate """
        self.logger.debug('CAhandler.trigger()')

        error = 'Method not implemented.'
        cert_bundle = None
        cert_raw = None

        self.logger.debug('CAhandler.trigger() ended with error: {0}'.format(error))
        return (error, cert_bundle, cert_raw)
