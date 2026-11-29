# test_spiderfoot.py
import http.server
import logging
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

import pytest
import urllib3

import sflib
from sflib import SpiderFoot


class TestSpiderFoot(unittest.TestCase):

    default_modules = [
        "sfp_binstring",
        "sfp_company",
        "sfp_cookie",
        "sfp_countryname",
        "sfp_creditcard",
        "sfp_email",
        "sfp_errors",
        "sfp_ethereum",
        "sfp_filemeta",
        "sfp_hashes",
        "sfp_iban",
        "sfp_names",
        "sfp_pageinfo",
        "sfp_phone",
        "sfp_webanalytics"
    ]

    test_tlds = "// ===BEGIN ICANN DOMAINS===\n\ncom\nnet\norg\n\n// // ===END ICANN DOMAINS===\n"

    def test_init_argument_options_of_invalid_type_should_raise_TypeError(self):
        invalid_types = [None, "", bytes(), list(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type), self.assertRaises(TypeError):
                SpiderFoot(invalid_type)

    def test_init_argument_options_with_empty_dict(self):
        sf = SpiderFoot(dict())
        self.assertIsInstance(sf, SpiderFoot)

    def test_init_argument_options_with_default_options(self):
        sf = SpiderFoot(self.default_options)
        self.assertIsInstance(sf, SpiderFoot)

    def test_attribute_dbh(self):
        sf = SpiderFoot(dict())

        sf.dbh = 'new handle'
        self.assertEqual('new handle', sf.dbh)

    def test_attribute_scanId(self):
        sf = SpiderFoot(dict())

        sf.scanId = 'new guid'
        self.assertEqual('new guid', sf.scanId)

    def test_attribute_socksProxy(self):
        sf = SpiderFoot(dict())

        sf.socksProxy = 'new socket'
        self.assertEqual('new socket', sf.socksProxy)

    def test_optValueToData_should_return_data_as_string(self):
        sf = SpiderFoot(self.default_options)

        test_string = "example string"
        opt_data = sf.optValueToData(test_string)
        self.assertIsInstance(opt_data, str)
        self.assertEqual(test_string, opt_data)

    def test_optValueToData_argument_val_filename_should_return_file_contents_as_string(self):
        sf = SpiderFoot(self.default_options)

        test_string = "@VERSION"
        opt_data = sf.optValueToData(test_string)
        self.assertIsInstance(opt_data, str)
        self.assertTrue(opt_data.startswith("SpiderFoot"))

    def test_optValueToData_argument_val_filename_containing_at_sign(self):
        sf = SpiderFoot(self.default_options)

        with tempfile.TemporaryDirectory(prefix="user@host-") as d:
            path = os.path.join(d, "opt.txt")
            with open(path, "w") as f:
                f.write("from a file")
            self.assertEqual(sf.optValueToData("@" + path), "from a file")

    def test_optValueToData_argument_val_invalid_type_should_return_None(self):
        sf = SpiderFoot(self.default_options)

        invalid_types = [None, bytes(), list(), int(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                opt_data = sf.optValueToData(invalid_type)
                self.assertEqual(opt_data, None)

    def test_error(self):
        sf = SpiderFoot(self.default_options)

        with self.assertLogs('spiderfoot.sflib', level='ERROR') as logs:
            sf.error(None)
            sf.error('example error message')
        self.assertEqual(['ERROR', 'ERROR'], [r.levelname for r in logs.records])
        self.assertEqual('example error message', logs.records[1].getMessage())

        # __logging False silences it
        sf = SpiderFoot(dict(self.default_options, __logging=False))
        with self.assertNoLogs('spiderfoot.sflib'):
            sf.error('example error message')

    def test_fatal_should_exit(self):
        sf = SpiderFoot(self.default_options)

        with self.assertRaises(SystemExit) as cm:
            sf.fatal(None)

        self.assertEqual(cm.exception.code, -1)

    def test_status(self):
        sf = SpiderFoot(self.default_options)

        with self.assertLogs('spiderfoot.sflib', level='DEBUG') as logs:
            sf.status(None)
            sf.status('example status message')
        self.assertEqual(['INFO', 'INFO'], [r.levelname for r in logs.records])
        self.assertEqual('example status message', logs.records[1].getMessage())

        sf = SpiderFoot(dict(self.default_options, __logging=False))
        with self.assertNoLogs('spiderfoot.sflib'):
            sf.status('example status message')

    def test_info(self):
        sf = SpiderFoot(self.default_options)

        with self.assertLogs('spiderfoot.sflib', level='DEBUG') as logs:
            sf.info(None)
            sf.info('example info message')
        self.assertEqual(['INFO', 'INFO'], [r.levelname for r in logs.records])
        self.assertEqual('example info message', logs.records[1].getMessage())

        sf = SpiderFoot(dict(self.default_options, __logging=False))
        with self.assertNoLogs('spiderfoot.sflib'):
            sf.info('example info message')

    def test_debug(self):
        # _debug is off by default: nothing is logged
        sf = SpiderFoot(self.default_options)
        with self.assertNoLogs('spiderfoot.sflib'):
            sf.debug(None)
            sf.debug('example debug message')

        sf = SpiderFoot(dict(self.default_options, _debug=True))
        with self.assertLogs('spiderfoot.sflib', level='DEBUG') as logs:
            sf.debug('example debug message')
        self.assertEqual(['DEBUG'], [r.levelname for r in logs.records])
        self.assertEqual('example debug message', logs.records[0].getMessage())

        # __logging False wins over _debug
        sf = SpiderFoot(dict(self.default_options, _debug=True, __logging=False))
        with self.assertNoLogs('spiderfoot.sflib'):
            sf.debug('example debug message')

    def test_hash_string_should_return_a_string(self):
        sf = SpiderFoot(dict())

        hash_string = sf.hashstring('example string')
        self.assertIsInstance(hash_string, str)
        self.assertEqual("aedfb92b3053a21a114f4f301a02a3c6ad5dff504d124dc2cee6117623eec706", hash_string)

    def test_cache_get_should_return_a_string(self):
        sf = SpiderFoot(dict())

        label = 'test-cache-label'
        data = 'test-cache-data'

        sf.cachePut(label, data)

        cache_get = sf.cacheGet(label, sf.opts.get('cacheperiod', 0))
        self.assertIsInstance(cache_get, str)
        self.assertEqual(data, cache_get)

    def test_config_serialize_invalid_opts_should_raise(self):
        sf = SpiderFoot(dict())

        with self.assertRaises(TypeError):
            sf.configSerialize(None, None)

    def test_config_serialize_should_return_a_dict(self):
        sf = SpiderFoot(dict())

        config = sf.configSerialize(dict(), None)
        self.assertIsInstance(config, dict)

    def test_config_unserialize_invalid_opts_should_raise(self):
        sf = SpiderFoot(dict())

        with self.assertRaises(TypeError):
            sf.configUnserialize(None, dict(), None)

    def test_config_unserialize_invalid_reference_point_should_raise(self):
        sf = SpiderFoot(dict())

        with self.assertRaises(TypeError):
            sf.configUnserialize(dict(), None, None)

    def test_config_unserialize_should_return_a_dict(self):
        sf = SpiderFoot(dict())

        config = sf.configUnserialize(dict(), dict(), True)
        self.assertIsInstance(config, dict)

    def test_cache_get_invalid_label_should_return_none(self):
        sf = SpiderFoot(dict())

        cache_get = sf.cacheGet('', sf.opts.get('cacheperiod', 0))
        self.assertEqual(None, cache_get)

    def test_cache_get_invalid_timeout_should_return_none(self):
        sf = SpiderFoot(dict())

        cache_get = sf.cacheGet('', None)
        self.assertEqual(None, cache_get)

    def test_modulesProducing_argument_events_should_return_a_list(self):
        sf = SpiderFoot(self.default_options)

        events = ['IP_ADDRESS', 'DOMAIN_NAME', 'INTERNET_NAME']

        modules_producing = sf.modulesProducing(events)
        self.assertIsInstance(modules_producing, list)

    def test_modulesProducing_argument_events_with_empty_value_should_return_a_list(self):
        sf = SpiderFoot(dict())

        modules_producing = sf.modulesProducing(list())
        self.assertIsInstance(modules_producing, list)

    def test_modulesConsuming_argument_events_should_return_a_list(self):
        sf = SpiderFoot(self.default_options)

        events = ['IP_ADDRESS', 'DOMAIN_NAME', 'INTERNET_NAME']

        modules_consuming = sf.modulesConsuming(events)
        self.assertIsInstance(modules_consuming, list)

    def test_modulesConsuming_argument_events_with_empty_value_should_return_a_list(self):
        sf = SpiderFoot(dict())

        modules_consuming = sf.modulesConsuming(list())
        self.assertIsInstance(modules_consuming, list)

    def test_eventsFromModules_argument_modules_with_empty_value_should_return_a_list(self):
        sf = SpiderFoot(self.default_options)

        events_from_modules = sf.eventsFromModules(list())
        self.assertIsInstance(events_from_modules, list)

    def test_eventsFromModules_argument_modules_should_return_events(self):
        sf = SpiderFoot(self.default_options)

        events_from_modules = sf.eventsFromModules(self.default_modules)
        self.assertIsInstance(events_from_modules, list)

    def test_eventsToModules_argument_modules_with_empty_value_should_return_a_list(self):
        sf = SpiderFoot(self.default_options)

        events_to_modules = sf.eventsToModules(list())
        self.assertIsInstance(events_to_modules, list)

    def test_eventsToModules_argument_modules_should_return_events(self):
        sf = SpiderFoot(self.default_options)

        events_to_modules = sf.eventsToModules(self.default_modules)
        self.assertIsInstance(events_to_modules, list)

    def test_url_fqdn_should_return_a_string(self):
        sf = SpiderFoot(dict())

        fqdn = sf.urlFQDN('http://localhost.local')
        self.assertIsInstance(fqdn, str)
        self.assertEqual("localhost.local", fqdn)

    def test_domain_keyword_should_return_a_string(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        keyword = sf.domainKeyword('www.spiderfoot.net', sf.opts.get('_internettlds'))
        self.assertIsInstance(keyword, str)
        self.assertEqual('spiderfoot', keyword)

        keyword = sf.domainKeyword('spiderfööt.example', sf.opts.get('_internettlds'))
        self.assertIsInstance(keyword, str)
        self.assertEqual('spiderfööt', keyword)

    def test_domain_keyword_invalid_domain_should_return_none(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        keyword = sf.domainKeyword("", sf.opts.get('_internettlds'))
        self.assertEqual(None, keyword)
        keyword = sf.domainKeyword([], sf.opts.get('_internettlds'))
        self.assertEqual(None, keyword)
        keyword = sf.domainKeyword(None, sf.opts.get('_internettlds'))
        self.assertEqual(None, keyword)
        keyword = sf.domainKeyword("net", sf.opts.get('_internettlds'))
        self.assertEqual(None, keyword)
        keyword = sf.domainKeyword(".net", sf.opts.get('_internettlds'))
        self.assertEqual(None, keyword)
        keyword = sf.domainKeyword(".", sf.opts.get('_internettlds'))
        self.assertEqual(None, keyword)

    def test_domain_keywords_should_return_a_set(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        domain_list = ['www.example.com', 'localhost.local']
        keywords = sf.domainKeywords(domain_list, sf.opts.get('_internettlds'))
        self.assertIsInstance(keywords, set)
        self.assertIn('localhost', keywords)
        self.assertIn('example', keywords)

    def test_domain_keywords_invalid_domainlist_should_return_a_set(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        keywords = sf.domainKeywords("", sf.opts.get('_internettlds'))
        self.assertIsInstance(keywords, set)
        keywords = sf.domainKeywords([], sf.opts.get('_internettlds'))
        self.assertIsInstance(keywords, set)
        keywords = sf.domainKeywords(None, sf.opts.get('_internettlds'))
        self.assertIsInstance(keywords, set)

    def test_host_domain_invalid_host_should_return_none(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        host_domain = sf.hostDomain(None, sf.opts.get('_internettlds'))
        self.assertEqual(None, host_domain)

    def test_host_domain_should_return_a_string(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        host_domain = sf.hostDomain('www.spiderfoot.net', sf.opts.get('_internettlds'))
        self.assertIsInstance(host_domain, str)
        self.assertEqual('spiderfoot.net', host_domain)

        host_domain = sf.hostDomain('spiderfoot.net', sf.opts.get('_internettlds'))
        self.assertIsInstance(host_domain, str)
        self.assertEqual('spiderfoot.net', host_domain)

        host_domain = sf.hostDomain('abc.www.spiderfoot.net', sf.opts.get('_internettlds'))
        self.assertIsInstance(host_domain, str)
        self.assertEqual('spiderfoot.net', host_domain)

    def test_host_domain_invalid_tldlist_should_return_none(self):
        sf = SpiderFoot(dict())

        host_domain = sf.hostDomain('spiderfoot.net', None)
        self.assertEqual(None, host_domain)

    def test_is_domain_valid_domain_should_return_true(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        is_domain = sf.isDomain('spiderfoot.net', sf.opts.get('_internettlds'))
        self.assertIsInstance(is_domain, bool)
        self.assertTrue(is_domain)

    def test_is_domain_invalid_domain_should_return_false(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                is_domain = sf.isDomain(invalid_type, sf.opts.get('_internettlds'))
                self.assertIsInstance(is_domain, bool)
                self.assertFalse(is_domain)

        is_domain = sf.isDomain("local", sf.opts.get('_internettlds'))
        self.assertIsInstance(is_domain, bool)
        self.assertFalse(is_domain)

        is_domain = sf.isDomain("spiderfoot.net\n.com", sf.opts.get('_internettlds'))
        self.assertIsInstance(is_domain, bool)
        self.assertFalse(is_domain)

    def test_is_domain_invalid_tldlist_should_return_false(self):
        sf = SpiderFoot(self.default_options)

        is_domain = sf.isDomain('spiderfoot.net', None)
        self.assertIsInstance(is_domain, bool)
        self.assertFalse(is_domain)

    def test_is_domain_invalid_tld_should_return_false(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        is_domain = sf.isDomain('spiderfoot.not_a_tld', sf.opts.get('_internettlds'))
        self.assertIsInstance(is_domain, bool)
        self.assertFalse(is_domain)

    def test_valid_host_invalid_tldlist_should_return_false(self):
        sf = SpiderFoot(self.default_options)

        is_host = sf.validHost('spiderfoot.net', None)
        self.assertIsInstance(is_host, bool)
        self.assertFalse(is_host)

    def test_valid_host_valid_host_should_return_true(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        is_host = sf.validHost('spiderfoot.net', sf.opts.get('_internettlds'))
        self.assertIsInstance(is_host, bool)
        self.assertTrue(is_host)

    def test_valid_host_invalid_host_should_return_false(self):
        sf = SpiderFoot(self.default_options)
        sf.opts['_internettlds'] = self.test_tlds

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                is_valid = sf.validHost(invalid_type, sf.opts.get('_internettlds'))
                self.assertIsInstance(is_valid, bool)
                self.assertFalse(is_valid)

        is_valid = sf.validHost("local", sf.opts.get('_internettlds'))
        self.assertIsInstance(is_valid, bool)
        self.assertFalse(is_valid)

        is_valid = sf.validHost('something.gif', sf.opts.get('_internettlds'))
        self.assertIsInstance(is_valid, bool)
        self.assertFalse(is_valid)

        is_valid = sf.validHost(".", sf.opts.get('_internettlds'))
        self.assertIsInstance(is_valid, bool)
        self.assertFalse(is_valid)

        is_valid = sf.validHost("spiderfoot.net\n.com", sf.opts.get('_internettlds'))
        self.assertIsInstance(is_valid, bool)
        self.assertFalse(is_valid)

    def test_valid_ip_should_return_a_boolean(self):
        sf = SpiderFoot(dict())

        valid_ip = sf.validIP('0.0.0.0')
        self.assertIsInstance(valid_ip, bool)
        self.assertTrue(valid_ip)

    def test_valid_ip6_should_return_a_boolean(self):
        sf = SpiderFoot(dict())

        valid_ip6 = sf.validIP6('::1')
        self.assertIsInstance(valid_ip6, bool)
        self.assertTrue(valid_ip6)

    def test_valid_ip_network_should_return_a_boolean(self):
        sf = SpiderFoot(dict())

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                valid_ip_network = sf.validIpNetwork(invalid_type)
                self.assertIsInstance(valid_ip_network, bool)
                self.assertFalse(valid_ip_network)

        valid_ip_network = sf.validIpNetwork("/")
        self.assertIsInstance(valid_ip_network, bool)
        self.assertFalse(valid_ip_network)

        valid_ip_network = sf.validIpNetwork('0.0.0.0/0')
        self.assertIsInstance(valid_ip_network, bool)
        self.assertTrue(valid_ip_network)

    def test_isPublicIpAddress_argument_ip_public_ip_address_should_return_True(self):
        sf = SpiderFoot(dict())
        self.assertTrue(sf.isPublicIpAddress('1.1.1.1'))
        self.assertTrue(sf.isPublicIpAddress('8.8.8.8'))

    def test_isPublicIpAddress_argument_ip_nonpublic_ip_address_should_return_False(self):
        sf = SpiderFoot(dict())

        ips = [
            '0.0.0.0',
            '127.0.0.1',
            '10.1.1.1',
            '172.16.1.1',
            '192.168.1.1',
            '255.240.0.0',
            '172.31.255.255',
            '224.0.1.0',
            '255.255.255.255',
            '169.254.0.1',
            '253.0.0.1',
            '::1',
            'ff00::1',
        ]
        for ip in ips:
            with self.subTest(ip=ip):
                self.assertFalse(sf.isPublicIpAddress(ip))

    def test_isPublicIpAddress_argument_ip_invalid_ip_address_should_return_False(self):
        sf = SpiderFoot(dict())
        self.assertFalse(sf.isPublicIpAddress('invalid ip address'))

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                self.assertFalse(sf.isPublicIpAddress(invalid_type))

    def test_normalizeDNS_should_strip_trailing_dots(self):
        sf = SpiderFoot(self.default_options)
        dns = sf.normalizeDNS(["example.local.", ["spiderfoot.net."]])
        self.assertIsInstance(dns, list)
        self.assertIn("example.local", dns)
        self.assertIn("spiderfoot.net", dns)

    def test_normalizeDNS_should_return_list(self):
        sf = SpiderFoot(self.default_options)

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                dns = sf.normalizeDNS(invalid_type)
                self.assertIsInstance(dns, list)

    # The resolver tests below answer from a mock (what one.one.one.one
    # resolves to); test/live/test_live_sflib_network.py asks the real DNS.
    ONE_ONE_V4 = ('one.one.one.one', [], ['1.1.1.1', '1.0.0.1'])
    ONE_ONE_V6 = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('2606:4700:4700::1111', 0, 0, 0)),
        (socket.AF_INET6, socket.SOCK_DGRAM, 17, '', ('2606:4700:4700::1111', 0, 0, 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('2606:4700:4700::1001', 0, 0, 0)),
    ]

    def test_resolve_host_should_return_list(self):
        from unittest import mock
        sf = SpiderFoot(self.default_options)

        with mock.patch('socket.gethostbyname_ex', return_value=self.ONE_ONE_V4) as lookup:
            addrs = sf.resolveHost('one.one.one.one')
        lookup.assert_called_once_with('one.one.one.one')
        self.assertIsInstance(addrs, list)
        self.assertTrue(addrs)
        self.assertIn('1.1.1.1', addrs)
        self.assertEqual(['1.1.1.1', '1.0.0.1'], addrs)

        addrs = sf.resolveHost(None)
        self.assertFalse(addrs)
        self.assertIsInstance(addrs, list)

    def test_resolve_ip_should_return_list(self):
        from unittest import mock
        sf = SpiderFoot(self.default_options)

        with mock.patch('socket.gethostbyaddr', return_value=('one.one.one.one', [], ['1.1.1.1'])) as lookup:
            addrs = sf.resolveIP('1.1.1.1')
        lookup.assert_called_once_with('1.1.1.1')
        self.assertIsInstance(addrs, list)
        self.assertTrue(addrs)
        self.assertIn('one.one.one.one', addrs)

        with mock.patch('socket.gethostbyaddr', return_value=('one.one.one.one', [], ['2606:4700:4700::1001'])) as lookup:
            addrs = sf.resolveIP('2606:4700:4700::1001')
        lookup.assert_called_once_with('2606:4700:4700::1001')
        self.assertIsInstance(addrs, list)
        self.assertTrue(addrs)
        self.assertIn('one.one.one.one', addrs)

        # invalid input is refused before any lookup
        with mock.patch('socket.gethostbyaddr') as lookup:
            for invalid in (None, [], "", 'not an address'):
                with self.subTest(invalid=invalid):
                    self.assertEqual([], sf.resolveIP(invalid))
        lookup.assert_not_called()

        addrs = sf.resolveIP(None)
        self.assertFalse(addrs)
        self.assertIsInstance(addrs, list)

        addrs = sf.resolveIP([])
        self.assertFalse(addrs)
        self.assertIsInstance(addrs, list)

        addrs = sf.resolveIP("")
        self.assertFalse(addrs)
        self.assertIsInstance(addrs, list)

    def test_resolve_host6_should_return_a_list(self):
        from unittest import mock
        sf = SpiderFoot(self.default_options)

        with mock.patch('socket.getaddrinfo', return_value=self.ONE_ONE_V6) as lookup:
            addrs = sf.resolveHost6('one.one.one.one')
        lookup.assert_called_once_with('one.one.one.one', None, socket.AF_INET6)
        self.assertIsInstance(addrs, list)
        self.assertTrue(addrs)
        self.assertIn('2606:4700:4700::1001', addrs)
        self.assertIn('2606:4700:4700::1111', addrs)
        self.assertEqual(2, len(addrs))

        addrs = sf.resolveHost6(None)
        self.assertFalse(addrs)
        self.assertIsInstance(addrs, list)

    def test_validate_ip_should_return_bool(self):
        sf = SpiderFoot(self.default_options)

        validate_ip = sf.validateIP(None, None)
        self.assertIsInstance(validate_ip, bool)
        self.assertFalse(validate_ip)

        from unittest import mock
        with mock.patch('socket.gethostbyname_ex', return_value=self.ONE_ONE_V4):
            validate_ip = sf.validateIP('one.one.one.one', '1.1.1.1')
            self.assertIsInstance(validate_ip, bool)
            self.assertTrue(validate_ip)

            self.assertFalse(sf.validateIP('one.one.one.one', '8.8.8.8'))

        with mock.patch('socket.getaddrinfo', return_value=self.ONE_ONE_V6):
            self.assertTrue(sf.validateIP('one.one.one.one', '2606:4700:4700::1111'))
            self.assertFalse(sf.validateIP('one.one.one.one', '2001:4860:4860::8888'))

        with mock.patch('socket.gethostbyname_ex', side_effect=socket.gaierror(-2, 'Name or service not known')):
            self.assertFalse(sf.validateIP('nxdomain.example', '1.1.1.1'))

        # not an address: no lookup at all
        with mock.patch('socket.gethostbyname_ex') as lookup:
            self.assertFalse(sf.validateIP('one.one.one.one', 'not an address'))
        lookup.assert_not_called()

    def test_safe_socket(self):
        sf = SpiderFoot(self.default_options)

        # a loopback listener: no network needed
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(('127.0.0.1', 0))
            server.listen(1)
            port = server.getsockname()[1]

            sock = sf.safeSocket('127.0.0.1', str(port), '3')
            try:
                self.assertIsInstance(sock, socket.socket)
                self.assertEqual(3, sock.gettimeout())
                self.assertEqual(('127.0.0.1', port), sock.getpeername())
                peer, _ = server.accept()
                with peer:
                    sock.sendall(b'ping')
                    self.assertEqual(b'ping', peer.recv(4))
            finally:
                sock.close()

        with self.assertRaises((TypeError, ValueError)):
            sf.safeSocket(None, None, None)

    def test_parse_cert_should_return_a_dict(self):
        sf = SpiderFoot(self.default_options)

        cert = "-----BEGIN CERTIFICATE-----\r\nMIIEkjCCA3qgAwIBAgIQCgFBQgAAAVOFc2oLheynCDANBgkqhkiG9w0BAQsFADA/MSQwIgYDVQQKExtEaWdpdGFsIFNpZ25hdHVyZSBUcnVzdCBDby4xFzAVBgNVBAMTDkRTVCBSb290IENBIFgzMB4XDTE2MDMxNzE2NDA0NloXDTIxMDMxNzE2NDA0NlowSjELMAkGA1UEBhMCVVMxFjAUBgNVBAoTDUxldCdzIEVuY3J5cHQxIzAhBgNVBAMTGkxldCdzIEVuY3J5cHQgQXV0aG9yaXR5IFgzMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnNMM8FrlLke3cl03g7NoYzDq1zUmGSXhvb418XCSL7e4S0EFq6meNQhY7LEqxGiHC6PjdeTm86dicbp5gWAf15Gan/PQeGdxyGkOlZHP/uaZ6WA8SMx+yk13EiSdRxta67nsHjcAHJyse6cF6s5K671B5TaYucv9bTyWaN8jKkKQDIZ0Z8h/pZq4UmEUEz9l6YKHy9v6Dlb2honzhT+Xhq+w3Brvaw2VFn3EK6BlspkENnWAa6xK8xuQSXgvopZPKiAlKQTGdMDQMc2PMTiVFrqoM7hD8bEfwzB/onkxEz0tNvjj/PIzark5McWvxI0NHWQWM6r6hCm21AvA2H3DkwIDAQABo4IBfTCCAXkwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAYYwfwYIKwYBBQUHAQEEczBxMDIGCCsGAQUFBzABhiZodHRwOi8vaXNyZy50cnVzdGlkLm9jc3AuaWRlbnRydXN0LmNvbTA7BggrBgEFBQcwAoYvaHR0cDovL2FwcHMuaWRlbnRydXN0LmNvbS9yb290cy9kc3Ryb290Y2F4My5wN2MwHwYDVR0jBBgwFoAUxKexpHsscfrb4UuQdf/EFWCFiRAwVAYDVR0gBE0wSzAIBgZngQwBAgEwPwYLKwYBBAGC3xMBAQEwMDAuBggrBgEFBQcCARYiaHR0cDovL2Nwcy5yb290LXgxLmxldHNlbmNyeXB0Lm9yZzA8BgNVHR8ENTAzMDGgL6AthitodHRwOi8vY3JsLmlkZW50cnVzdC5jb20vRFNUUk9PVENBWDNDUkwuY3JsMB0GA1UdDgQWBBSoSmpjBH3duubRObemRWXv86jsoTANBgkqhkiG9w0BAQsFAAOCAQEA3TPXEfNjWDjdGBX7CVW+dla5cEilaUcne8IkCJLxWh9KEik3JHRRHGJouM2VcGfl96S8TihRzZvoroed6ti6WqEBmtzw3Wodatg+VyOeph4EYpr/1wXKtx8/wApIvJSwtmVi4MFU5aMqrSDE6ea73Mj2tcMyo5jMd6jmeWUHK8so/joWUoHOUgwuX4Po1QYz+3dszkDqMp4fklxBwXRsW10KXzPMTZ+sOPAveyxindmjkW8lGy+QsRlGPfZ+G6Z6h7mjem0Y+iWlkYcV4PIWL1iwBi8saCbGS5jN2p8M+X+Q7UNKEkROb3N6KOqkqm57TH2H3eDJAkSnh6/DNFu0Qg==\r\n-----END CERTIFICATE-----"

        parse_cert = sf.parseCert(cert)
        self.assertIsInstance(parse_cert, dict)

        parse_cert = sf.parseCert(cert, 'spiderfoot.net')
        self.assertIsInstance(parse_cert, dict)

    def test_parse_cert_invalid_cert_should_return_none(self):
        sf = SpiderFoot(self.default_options)

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                parse_cert = sf.parseCert(invalid_type, 'spiderfoot.net', 30)
                self.assertEqual(None, parse_cert)

    def test_parse_cert_invalid_fqdn_should_return_none(self):
        sf = SpiderFoot(self.default_options)

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                parse_cert = sf.parseCert(None, invalid_type, 30)
                self.assertEqual(None, parse_cert)

    def test_parse_cert_invalid_expiringdays_should_return_none(self):
        sf = SpiderFoot(self.default_options)

        invalid_types = [None, "", bytes(), list()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                parse_cert = sf.parseCert(None, 'spiderfoot.net', invalid_type)
                self.assertEqual(None, parse_cert)

    def test_get_session_should_return_a_session(self):
        import requests

        from sflib import RedirectSafeSession
        sf = SpiderFoot(self.default_options)
        session = sf.getSession()
        self.assertIsInstance(session, requests.sessions.Session)
        self.assertIsInstance(session, RedirectSafeSession)

    def test_remove_url_creds_should_remove_credentials_from_url(self):
        url = "http://local/?key=secret&pass=secret&user=secret&password=secret"

        sf = SpiderFoot(self.default_options)
        new_url = sf.removeUrlCreds(url)
        self.assertNotIn("secret", new_url)

    def test_isValidLocalOrLoopbackIp_argument_ip_valid_local_or_loopback_should_return_True(self):
        sf = SpiderFoot(self.default_options)
        self.assertTrue(sf.isValidLocalOrLoopbackIp('127.0.0.1'))
        self.assertTrue(sf.isValidLocalOrLoopbackIp('127.0.0.2'))
        self.assertTrue(sf.isValidLocalOrLoopbackIp('::1'))
        self.assertTrue(sf.isValidLocalOrLoopbackIp('10.1.1.1'))
        self.assertTrue(sf.isValidLocalOrLoopbackIp('fdd1:a677:c70c:b8c5:1234:1234:1234:1234'))

    def test_isValidLocalOrLoopbackIp_argument_ip_remote_ip_should_return_False(self):
        sf = SpiderFoot(self.default_options)
        self.assertFalse(sf.isValidLocalOrLoopbackIp('1.1.1.1'))
        self.assertFalse(sf.isValidLocalOrLoopbackIp('2606:4700:4700::1111'))

    def test_isValidLocalOrLoopbackIp_argument_ip_invalid_ip_should_return_False(self):
        sf = SpiderFoot(self.default_options)
        self.assertFalse(sf.isValidLocalOrLoopbackIp('0'))
        self.assertFalse(sf.isValidLocalOrLoopbackIp('invalid ip address'))

    def test_useProxyForUrl_argument_url_with_private_host_should_return_False(self):
        opts = self.default_options

        proxy_host = 'proxy.spiderfoot.net'

        opts['_socks1type'] = '5'
        opts['_socks2addr'] = proxy_host
        opts['_socks3port'] = '8080'

        sf = SpiderFoot(opts)
        self.assertFalse(sf.useProxyForUrl('10.1.1.1'))
        self.assertFalse(sf.useProxyForUrl('172.16.1.1'))
        self.assertFalse(sf.useProxyForUrl('192.168.1.1'))
        self.assertFalse(sf.useProxyForUrl('127.0.0.1'))
        self.assertFalse(sf.useProxyForUrl('localhost'))
        self.assertFalse(sf.useProxyForUrl('test.local'))

    def test_useProxyForUrl_argument_url_with_proxy_host_should_return_False(self):
        opts = self.default_options

        proxy_host = 'proxy.spiderfoot.net'

        opts['_socks1type'] = '5'
        opts['_socks2addr'] = proxy_host
        opts['_socks3port'] = '8080'

        sf = SpiderFoot(opts)
        self.assertFalse(sf.useProxyForUrl(proxy_host))

    def test_useProxyForUrl_argument_url_with_public_host_should_return_True(self):
        opts = self.default_options

        proxy_host = 'proxy.spiderfoot.net'

        opts['_socks1type'] = '5'
        opts['_socks2addr'] = proxy_host
        opts['_socks3port'] = '8080'

        sf = SpiderFoot(opts)
        self.assertTrue(sf.useProxyForUrl('spiderfoot.net'))
        self.assertTrue(sf.useProxyForUrl('1.1.1.1'))

    # https://spiderfoot.net/ answers with a 301 redirect, which a GET
    # follows to a 200 page and a HEAD reports as is. The mock below stands
    # in for it; test/live/test_live_sflib_network.py fetches the real site.
    SITE = 'https://spiderfoot.net/'
    SITE_WWW = 'https://www.spiderfoot.net/'

    def test_fetchUrl_argument_url_should_return_http_response_as_dict(self):
        import responses
        sf = SpiderFoot(self.default_options)

        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, self.SITE, status=301, headers={'Location': self.SITE_WWW})
            rsps.add(responses.GET, self.SITE_WWW, body='<html><title>SpiderFoot</title></html>',
                     content_type='text/html; charset=utf-8')
            res = sf.fetchUrl(self.SITE)

        self.assertIsInstance(res, dict)
        self.assertEqual(res['code'], "200")
        self.assertNotEqual(res['content'], None)
        self.assertEqual('<html><title>SpiderFoot</title></html>', res['content'])
        self.assertEqual(self.SITE_WWW, res['realurl'])
        self.assertEqual([self.SITE], res['history'])

    def test_fetchUrl_argument_headOnly_should_return_http_response_as_dict(self):
        import responses
        sf = SpiderFoot(self.default_options)

        with responses.RequestsMock() as rsps:
            rsps.add(responses.HEAD, self.SITE, status=301, headers={'Location': self.SITE_WWW})
            res = sf.fetchUrl(self.SITE, headOnly=True)
            # HEAD only: the redirect is reported, not followed
            self.assertEqual(['HEAD'], [c.request.method for c in rsps.calls])

        self.assertIsInstance(res, dict)
        self.assertEqual(res['code'], "301")
        self.assertEqual(res['content'], None)
        self.assertEqual(self.SITE_WWW, res['realurl'])

    def test_fetchUrl_argument_url_invalid_type_should_return_none(self):
        sf = SpiderFoot(self.default_options)

        invalid_types = [None, list(), bytes(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                res = sf.fetchUrl(invalid_type)
                self.assertEqual(None, res)

    def test_fetchUrl_argument_url_invalid_url_should_return_None(self):
        sf = SpiderFoot(self.default_options)

        res = sf.fetchUrl("")
        self.assertEqual(None, res)

        res = sf.fetchUrl("://spiderfoot.net/")
        self.assertEqual(None, res)

        res = sf.fetchUrl("file:///etc/hosts")
        self.assertEqual(None, res)

        res = sf.fetchUrl("irc://spiderfoot.net:6697/")
        self.assertEqual(None, res)

    def test_check_dns_wildcard_invalid_target_should_return_none(self):
        sf = SpiderFoot(self.default_options)

        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                check_dns_wildcard = sf.checkDnsWildcard(invalid_type)
                self.assertIsInstance(check_dns_wildcard, bool)

    def test_check_dns_wildcard_should_return_a_boolean(self):
        from unittest import mock
        sf = SpiderFoot(self.default_options)

        # a wildcard domain answers for a random name under it
        with mock.patch('socket.gethostbyname_ex', return_value=('x.wildcard.example', [], ['192.0.2.10'])) as lookup:
            check_dns_wildcard = sf.checkDnsWildcard('wildcard.example')
        self.assertIsInstance(check_dns_wildcard, bool)
        self.assertTrue(check_dns_wildcard)
        lookup.assert_called_once()
        self.assertRegex(lookup.call_args[0][0], r'^[bcdfghjklmnpqrstvwxyz3-9]{10}\.wildcard\.example$')

        with mock.patch('socket.gethostbyname_ex', side_effect=socket.gaierror(-2, 'Name or service not known')):
            check_dns_wildcard = sf.checkDnsWildcard('local')
        self.assertIsInstance(check_dns_wildcard, bool)
        self.assertFalse(check_dns_wildcard)

    def test_google_iterate_without_query_returns_none(self):
        from unittest import mock
        sf = SpiderFoot(self.default_options)
        # deprecated in favour of spiderfoot.search, and says so once per process
        with mock.patch.object(SpiderFoot, '_googleIterateWarned', False):
            with self.assertWarns(DeprecationWarning):
                self.assertIsNone(sf.googleIterate(None, None))
            self.assertIsNone(sf.googleIterate("", {}))

    def test_bing_iterate_is_retired(self):
        # The Bing Search API was retired; the method went with it.
        self.assertFalse(hasattr(SpiderFoot, 'bingIterate'))


def _selfSignedCert(cn: str, sans: list = None, days: int = 30):
    """Make a throwaway self-signed certificate and key, both as PEM bytes."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example, Inc."),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days))
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    cert = builder.sign(key, hashes.SHA256())
    certPem = cert.public_bytes(serialization.Encoding.PEM)
    keyPem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return certPem, keyPem


class _FakeResponse:
    def __init__(self, url, status=200, content=b'ok', headers=None):
        self.url = url
        self.status_code = status
        self.content = content
        self.headers = headers or {}


class _FakeSession:
    """Stands in for requests.Session: get/post/head either raise or answer."""

    def __init__(self, raises=None, response=None):
        self.raises = raises
        self.response = response
        self.calls = []

    def _answer(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.raises is not None:
            raise self.raises
        return self.response or _FakeResponse(url)

    get = post = head = _answer


class TestSpiderFootHardening(unittest.TestCase):
    """Offline tests for the 2026-11 sflib fixes (no network needed)."""

    test_tlds = "// ===BEGIN ICANN DOMAINS===\n\ncom\nnet\norg\n\n// // ===END ICANN DOMAINS===\n"

    def sf(self, **opts):
        options = dict(self.default_options)
        options.update(opts)
        return SpiderFoot(options)

    # ---- logging helpers ------------------------------------------------

    def test_logging_helpers_tolerate_missing_log_options(self):
        sf = SpiderFoot(dict())
        sf.debug("no _debug key")
        sf.info("no __logging key")
        sf.error("no __logging key", exc_info=False)
        sf.status("no __logging key")
        self.assertFalse(sf.useProxyForUrl("https://spiderfoot.net/"))

    # ---- validIP / validIP6 / validIpNetwork -----------------------------

    def test_validIP_accepts_only_full_dotted_quads(self):
        sf = SpiderFoot(dict())
        for good in ['0.0.0.0', '1.2.3.4', '192.0.2.10', '255.255.255.255']:
            with self.subTest(address=good):
                self.assertTrue(sf.validIP(good))
        for bad in ['192.0.2.10 -iL /etc/passwd', '127.1', '0x7f.0.0.1', '10', '01.2.3.4', '1.2.3.04',
                    '1.2.3.4\n', ' 1.2.3.4', '1.2.3.4 ', '1.2.3.256', '1.2.3', '::1', 'localhost', '',
                    None, 1234, b'1.2.3.4', ['1.2.3.4']]:
            with self.subTest(address=bad):
                self.assertFalse(sf.validIP(bad))

    def test_validIP_accepts_netaddr_addresses(self):
        import netaddr
        sf = SpiderFoot(dict())
        self.assertTrue(sf.validIP(netaddr.IPAddress('1.1.1.1')))
        self.assertTrue(sf.validIP6(netaddr.IPAddress('2606:4700:4700::1111')))
        self.assertTrue(sf.isPublicIpAddress(netaddr.IPAddress('1.1.1.1')))

    def test_validIP6_refuses_whitespace_and_trailing_text(self):
        sf = SpiderFoot(dict())
        for good in ['::1', '2001:db8::1', '::ffff:192.0.2.1', 'fe80::1']:
            with self.subTest(address=good):
                self.assertTrue(sf.validIP6(good))
        for bad in ['::1\n', ' ::1', '::1 x', '2001:db8::/32', 'fe80::1%eth0', '1.2.3.4', 'x', None, 6]:
            with self.subTest(address=bad):
                self.assertFalse(sf.validIP6(bad))

    def test_validIpNetwork_requires_full_address_and_decimal_prefix(self):
        sf = SpiderFoot(dict())
        for good in ['0.0.0.0/0', '10.0.0.0/8', '192.0.2.0/24', '192.0.2.10/32', '::/0', '2001:db8::/32', '2001:db8::1/128']:
            with self.subTest(cidr=good):
                self.assertTrue(sf.validIpNetwork(good))
        for bad in ['10/8', '10.1/16', '0x0a.0.0.0/8', '10.0.0.0/8 junk', '10.0.0.0/8\n', '10.0.0.0/ 8',
                    '10.0.0.0/+8', '10.0.0.0/08', '10.0.0.0/33', '2001:db8::/129', '1.2.3.0/255.255.255.0',
                    '1.2.3.4//24', '1.2.3.4/24/1', '1.2.3.4', '/24', '1.2.3.4/']:
            with self.subTest(cidr=bad):
                self.assertFalse(sf.validIpNetwork(bad))

    # ---- DNS resolution -----------------------------------------------

    def test_resolveHost_returns_only_addresses(self):
        from unittest import mock
        sf = SpiderFoot(dict())
        answer = ('abcdefghijkl.3.1.1.127.dnsbl.httpbl.org', ['alias.httpbl.org'], ['127.1.1.3', '127.1.1.3', '127.0.0.2'])
        with mock.patch('socket.gethostbyname_ex', return_value=answer):
            self.assertEqual(['127.1.1.3', '127.0.0.2'], sf.resolveHost('abcdefghijkl.3.1.1.127.dnsbl.httpbl.org'))

    def test_resolveHost_failure_returns_empty_list(self):
        import socket
        from unittest import mock
        sf = SpiderFoot(dict())
        with mock.patch('socket.gethostbyname_ex', side_effect=socket.gaierror(-2, 'Name or service not known')):
            self.assertEqual([], sf.resolveHost('nxdomain.example'))
        with mock.patch('socket.gethostbyname_ex', return_value=('x.example', [], [])):
            self.assertEqual([], sf.resolveHost('x.example'))

    def test_resolveHost_quiet_keeps_the_query_name_out_of_logs(self):
        import socket
        from unittest import mock
        sf = self.sf(_debug=True)
        query = '2.0.0.127.SECRETDQSKEY1234.zen.dq.spamhaus.net'
        with self.assertLogs('spiderfoot.sflib', level='DEBUG') as logs:
            with mock.patch('socket.gethostbyname_ex', return_value=(query, [], ['127.0.0.2'])):
                self.assertEqual(['127.0.0.2'], sf.resolveHost(query, quiet=True))
            with mock.patch('socket.gethostbyname_ex', side_effect=socket.gaierror(-2, 'not known')):
                self.assertEqual([], sf.resolveHost(query, quiet=True))
            with mock.patch('socket.getaddrinfo', side_effect=socket.gaierror(-2, 'not known')):
                self.assertEqual([], sf.resolveHost6(query, quiet=True))
        self.assertNotIn('SECRETDQSKEY1234', '\n'.join(logs.output))
        self.assertIn('127.0.0.2', '\n'.join(logs.output))

        with self.assertLogs('spiderfoot.sflib', level='DEBUG') as logs:
            with mock.patch('socket.gethostbyname_ex', return_value=('www.example.com', [], ['192.0.2.1'])):
                sf.resolveHost('www.example.com')
        self.assertIn('www.example.com', '\n'.join(logs.output))

    def test_resolveIP_returns_only_names(self):
        from unittest import mock
        sf = SpiderFoot(dict())
        answer = ('one.one.one.one.', ['alias.example.', '1.1.1.1'], ['1.1.1.1'])
        with mock.patch('socket.gethostbyaddr', return_value=answer):
            self.assertEqual(['one.one.one.one', 'alias.example'], sf.resolveIP('1.1.1.1'))

    def test_resolveHost6_strips_zone_and_duplicates(self):
        import socket
        from unittest import mock
        sf = SpiderFoot(dict())
        answer = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('2606:4700:4700::1111', 0, 0, 0)),
            (socket.AF_INET6, socket.SOCK_DGRAM, 17, '', ('2606:4700:4700::1111', 0, 0, 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('fe80::1%eth0', 0, 0, 2)),
        ]
        with mock.patch('socket.getaddrinfo', return_value=answer):
            self.assertEqual(['2606:4700:4700::1111', 'fe80::1'], sf.resolveHost6('one.one.one.one'))

    # ---- validHost / PublicSuffixList cache ------------------------------

    def test_validHost_parses_the_suffix_list_once(self):
        from unittest import mock

        import sflib
        SpiderFoot._pslCache.clear()
        SpiderFoot._pslByObject.clear()
        sf = SpiderFoot(dict())
        with mock.patch('sflib.PublicSuffixList', wraps=sflib.PublicSuffixList) as psl:
            for host in ['spiderfoot.net', 'www.spiderfoot.net', 'something.gif', 'a.example.org']:
                sf.validHost(host, self.test_tlds)
            self.assertTrue(sf.isDomain('spiderfoot.net', self.test_tlds))
            self.assertEqual(1, psl.call_count)
            # hostDomain accepts unknown TLDs, so it needs its own parse
            self.assertEqual('spiderfoot.net', sf.hostDomain('www.spiderfoot.net', self.test_tlds))
            self.assertEqual('spiderfoot.net', sf.hostDomain('spiderfoot.net', self.test_tlds))
            self.assertEqual(2, psl.call_count)

            # The scanner hands each module its own copy of the lines: one parse serves them all
            lines = self.test_tlds.splitlines()
            copies = [list(lines) for _ in range(SpiderFoot._pslCacheSize + 2)]
            for copy in [lines] + copies:
                self.assertTrue(sf.validHost('spiderfoot.net', copy))
                self.assertTrue(sf.validHost('www.spiderfoot.net', copy))
                self.assertFalse(sf.validHost('something.gif', copy))
            self.assertEqual(3, psl.call_count)

            # A list changed in place is parsed again
            lines.append('gif')
            self.assertTrue(sf.validHost('something.gif', lines))
            self.assertEqual(4, psl.call_count)
        self.assertLessEqual(len(SpiderFoot._pslCache), SpiderFoot._pslCacheSize)
        self.assertLessEqual(len(SpiderFoot._pslByObject), SpiderFoot._pslByObjectSize)

    def test_validHost_results_unchanged_by_cache(self):
        SpiderFoot._pslCache.clear()
        SpiderFoot._pslByObject.clear()
        sf = SpiderFoot(dict())
        for _ in range(2):
            self.assertTrue(sf.validHost('spiderfoot.net', self.test_tlds))
            self.assertFalse(sf.validHost('something.gif', self.test_tlds))
            self.assertFalse(sf.validHost('local', self.test_tlds))
            self.assertFalse(sf.isDomain('www.spiderfoot.net', self.test_tlds))

    # ---- safeSSLSocket / parseCert -------------------------------------

    def _tlsServer(self, certPem, keyPem):
        """Serve one TLS handshake on 127.0.0.1; return (port, sni_names, thread)."""
        import os
        import socket
        import ssl
        import tempfile
        import threading

        tmp = tempfile.mkdtemp()
        certFile = os.path.join(tmp, 'cert.pem')
        keyFile = os.path.join(tmp, 'key.pem')
        with open(certFile, 'wb') as f:
            f.write(certPem)
        with open(keyFile, 'wb') as f:
            f.write(keyPem)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certFile, keyFile)
        sni = []
        ctx.sni_callback = lambda sslobj, name, context: sni.append(name)

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(('127.0.0.1', 0))
        listener.listen(2)
        listener.settimeout(10)

        def serve():
            try:
                conn, _ = listener.accept()
                conn.settimeout(10)
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1)
            except Exception:  # noqa: S110 - the client side asserts
                pass
            finally:
                listener.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()

        def cleanup():
            for f in (certFile, keyFile):
                os.unlink(f)
            os.rmdir(tmp)
        self.addCleanup(cleanup)
        return listener.getsockname()[1], sni, t

    def test_safeSSLSocket_connects_to_an_ip_without_sni(self):
        import ssl
        certPem, keyPem = _selfSignedCert('localhost', ['localhost'])
        port, sni, t = self._tlsServer(certPem, keyPem)

        sf = SpiderFoot(dict())
        sock = sf.safeSSLSocket('127.0.0.1', port, 5)
        try:
            self.assertIsInstance(sock, ssl.SSLSocket)
            der = sock.getpeercert(True)
            self.assertEqual(certPem.decode().strip(), ssl.DER_cert_to_PEM_cert(der).strip())
        finally:
            sock.close()
        t.join(10)
        self.assertEqual([None], sni)

    def test_safeSSLSocket_sends_sni_for_names(self):
        import ssl
        certPem, keyPem = _selfSignedCert('localhost', ['localhost'])
        port, sni, t = self._tlsServer(certPem, keyPem)

        sf = SpiderFoot(dict())
        with mock_ipv4_localhost():
            sock = sf.safeSSLSocket('localhost', port, 5)
        try:
            self.assertIsInstance(sock, ssl.SSLSocket)
            pem = ssl.DER_cert_to_PEM_cert(sock.getpeercert(True))
        finally:
            sock.close()
        t.join(10)
        self.assertEqual(['localhost'], sni)

        cert = sf.parseCert(pem, 'localhost')
        self.assertEqual('CN=localhost,O=Example\\, Inc.,C=US', cert['issued'])
        self.assertFalse(cert['mismatch'])

    def test_parseCert_uses_rfc4514_names_and_utc_expiry(self):
        sf = SpiderFoot(dict())
        cert = sf.parseCert(TestSpiderFootHardening.LE_X3)
        self.assertEqual("CN=Let's Encrypt Authority X3,O=Let's Encrypt,C=US", cert['issued'])
        self.assertEqual("CN=DST Root CA X3,O=Digital Signature Trust Co.", cert['issuer'])
        self.assertNotIn('<Name(', cert['issued'] + cert['issuer'])
        # notAfter 2021-03-17 16:40:46 UTC, whatever the local time zone
        self.assertEqual(1615999246, cert['expiry'])
        self.assertEqual('2021-03-17 16:40:46', cert['expirystr'])
        self.assertTrue(cert['expired'])

    def test_parseCert_cn_must_equal_the_name(self):
        sf = SpiderFoot(dict())
        pem, _ = _selfSignedCert('www.example.com.evil.net')
        self.assertTrue(sf.parseCert(pem.decode(), 'www.example.com')['mismatch'])
        self.assertFalse(sf.parseCert(pem.decode(), 'www.example.com.evil.net')['mismatch'])

        pem, _ = _selfSignedCert('Example', ['example.com', '*.example.com'])
        cert = sf.parseCert(pem.decode(), 'www.example.com')
        self.assertFalse(cert['mismatch'])
        self.assertIn('*.example.com', cert['hosts'])
        self.assertTrue(sf.parseCert(pem.decode(), 'example.net')['mismatch'])

    # ---- removeUrlCreds ---------------------------------------------------

    def test_removeUrlCreds_masks_query_credentials_case_insensitively(self):
        sf = SpiderFoot(dict())
        url = ("https://api.example.com/v1?q=1&KEY=k1secret&Api_Key=k2secret&apikey=k3secret&access_key=k4secret"
               "&TOKEN=k5secret&receipt=k6secret&password=k7secret&user=k8secret&x=1#frag")
        clean = sf.removeUrlCreds(url)
        for n in range(1, 9):
            self.assertNotIn(f"k{n}secret", clean)
        self.assertIn("q=1&KEY=XXX", clean)
        self.assertTrue(clean.endswith("&x=1#frag"))

        # Any name ending in key/token/secret/password counts, as 'key=\S+' once did
        url = ("https://feed.example/x?authkey=k1secret&LicenseKey=k2secret&apitoken=k3secret&client_secret=k4secret"
               "&api-key=k5secret&x_user=k6secret&pageToken=k7secret&adminpassword=k8secret")
        clean = sf.removeUrlCreds(url)
        for n in range(1, 9):
            self.assertNotIn(f"k{n}secret", clean)
        self.assertIn("authkey=XXX&LicenseKey=XXX&apitoken=XXX", clean)

        # Names that only contain such a word are left alone
        for url in ["https://example.com/?keywords=a+b&q=keys", "https://example.com/?bypass=1&enduser=2&author=3"]:
            with self.subTest(url=url):
                self.assertEqual(url, sf.removeUrlCreds(url))

    def test_removeUrlCreds_masks_keys_in_url_paths(self):
        sf = SpiderFoot(dict())
        key = "0123456789abcdef0123456789abcdef0123456789abcdef"
        cases = {
            f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv":
                "https://urlhaus-api.abuse.ch/v2/files/exports/XXX/recent.csv",
            f"https://threatfox-api.abuse.ch/v2/files/exports/misp/{key}/full.json":
                "https://threatfox-api.abuse.ch/v2/files/exports/misp/XXX/full.json",
            f"https://mb-api.abuse.ch/v2/files/samples/{key}/2026-11-29.zip":
                "https://mb-api.abuse.ch/v2/files/samples/XXX/2026-11-29.zip",
            f"https://hunting-api.abuse.ch/v2/{key}/query/":
                "https://hunting-api.abuse.ch/v2/XXX/query/",
            "https://api.telegram.org/bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/getMe":
                "https://api.telegram.org/botXXX/getMe",
            "https://api.telegram.org/file/bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/photos/file_1.jpg":
                "https://api.telegram.org/file/botXXX/photos/file_1.jpg",
            "https://www.ipqualityscore.com/api/json/ip/IPQSKEY0123456789/192.0.2.1?strictness=1":
                "https://www.ipqualityscore.com/api/json/ip/XXX/192.0.2.1?strictness=1",
            "https://www.bitcoinwhoswho.com/api/scam/BWWKEY0123456789?address=1BoatSLRHtKNngkdXEeobR76b53LETtpyT":
                "https://www.bitcoinwhoswho.com/api/scam/XXX?address=1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
            "https://alice:hunter2pass@example.com/path?x=1":
                "https://XXX@example.com/path?x=1",
            # an unescaped '@' in the password leaves nothing behind
            "https://alice:hunter@2pass@example.com/path?x=1":
                "https://XXX@example.com/path?x=1",
            "https://ghp_0123456789abcdef@github.com/org/repo.git":
                "https://XXX@github.com/org/repo.git",
        }
        for url, expected in cases.items():
            with self.subTest(url=url):
                self.assertEqual(expected, sf.removeUrlCreds(url))

        # Ordinary paths are left alone
        for url in ["https://urlhaus-api.abuse.ch/v1/host/", "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
                    "https://www.ipqualityscore.com/documentation", "https://example.com/u/a@b.c?x=1",
                    "https://api.telegram.org/", "mailto:someone@example.com"]:
            with self.subTest(url=url):
                self.assertEqual(url, sf.removeUrlCreds(url))

        self.assertEqual("", sf.removeUrlCreds(""))
        self.assertIsNone(sf.removeUrlCreds(None))

    def test_fetchErrorText_scrubs_the_bare_path_urllib3_quotes(self):
        import requests
        sf = SpiderFoot(dict())
        url = "https://www.ipqualityscore.com/api/json/ip/IPQSKEY0123456789/192.0.2.1?strictness=1&key=abc123"
        e = requests.exceptions.ConnectionError(
            "HTTPSConnectionPool(host='www.ipqualityscore.com', port=443): Max retries exceeded with url: "
            "/api/json/ip/IPQSKEY0123456789/192.0.2.1?strictness=1&key=abc123 (Caused by NewConnectionError())")
        text = sf._fetchErrorText(e, url)
        self.assertNotIn("IPQSKEY0123456789", text)
        self.assertNotIn("abc123", text)
        self.assertIn("/api/json/ip/XXX/192.0.2.1?strictness=1&key=XXX", text)

    # ---- fetchUrl logging ---------------------------------------------

    def test_fetchUrl_noLog_logs_nothing_above_debug(self):
        import logging

        import requests
        url = "https://api.telegram.org/bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/getMe?token=t0psecret"

        for raises in (None, requests.exceptions.ConnectionError(
                "HTTPSConnectionPool(host='api.telegram.org', port=443): Max retries exceeded with url: "
                "/bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/getMe?token=t0psecret")):
            with self.subTest(raises=raises):
                sf = self.sf(_debug=True)
                session = _FakeSession(raises=raises)
                sf.getSession = lambda session=session: session
                with self.assertLogs('spiderfoot.sflib', level='DEBUG') as logs:
                    res = sf.fetchUrl(url, noLog=True)
                self.assertEqual(1, len(session.calls))
                self.assertEqual(url, session.calls[0][0])
                self.assertEqual({logging.DEBUG}, {r.levelno for r in logs.records})
                text = '\n'.join(logs.output)
                self.assertNotIn('AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw', text)
                self.assertNotIn('t0psecret', text)
                if raises is None:
                    self.assertEqual('200', res['code'])
                    self.assertIn('Fetched https://api.telegram.org/botXXX/getMe?token=XXX', text)
                else:
                    self.assertIsNone(res['code'])
                    self.assertIn('Failed to connect to https://api.telegram.org/botXXX/getMe?token=XXX', text)

        # noLog=False and debug off: the closing line and failures are logged, scrubbed
        sf = self.sf(_debug=False)
        sf.getSession = lambda: _FakeSession()
        with self.assertLogs('spiderfoot.sflib', level='INFO') as logs:
            sf.fetchUrl(url)
        self.assertEqual(['INFO', 'INFO'], [r.levelname for r in logs.records])
        self.assertIn('Fetched https://api.telegram.org/botXXX/getMe?token=XXX', logs.output[-1])

        sf.getSession = lambda: _FakeSession(raises=requests.exceptions.ConnectTimeout("timed out"))
        with self.assertLogs('spiderfoot.sflib', level='INFO') as logs:
            self.assertIsNone(sf.fetchUrl(url)['code'])
        self.assertEqual('ERROR', logs.records[-1].levelname)
        self.assertNotIn('AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw', '\n'.join(logs.output))

        # With debug off, noLog=True is silent
        sf.getSession = lambda: _FakeSession()
        with self.assertNoLogs('spiderfoot.sflib', level='DEBUG'):
            sf.fetchUrl(url, noLog=True)

    def test_fetchUrl_logs_the_proxy_without_its_credentials(self):
        # sfscan builds socksProxy from _socks4user/_socks5pwd, unescaped
        for proxy, logged in [('socks5h://alice:pw1@127.0.0.1:1080', 'proxy=socks5h://XXX@127.0.0.1:1080'),
                              ('socks5h://alice:p@ss/w0rd@127.0.0.1:1080', 'proxy=socks5h://XXX@127.0.0.1:1080'),
                              ('socks5h://127.0.0.1:9050', 'proxy=socks5h://127.0.0.1:9050'),
                              (None, 'proxy=None')]:
            with self.subTest(proxy=proxy):
                sf = self.sf(_debug=False)
                sf.socksProxy = proxy
                sf.getSession = lambda: _FakeSession()
                with self.assertLogs('spiderfoot.sflib', level='INFO') as logs:
                    sf.fetchUrl("https://spiderfoot.net/")
                text = '\n'.join(logs.output)
                self.assertIn(logged, text)
                for secret in ('pw1', 'p@ss', 'w0rd', 'alice'):
                    self.assertNotIn(secret, text)

    def test_fetchUrl_invalid_url_logs_are_scrubbed(self):
        sf = self.sf(_debug=True)
        with self.assertLogs('spiderfoot.sflib', level='DEBUG') as logs:
            self.assertIsNone(sf.fetchUrl("ftp://user:hunter2pass@example.com/?key=abcsecret"))
        self.assertNotIn('hunter2pass', '\n'.join(logs.output))
        self.assertNotIn('abcsecret', '\n'.join(logs.output))

    # ---- cveInfo ------------------------------------------------------------

    # Trimmed from live replies of 2026-11-29:
    # https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-7450
    NVD_V40 = {
        "resultsPerPage": 1, "startIndex": 0, "totalResults": 1, "format": "NVD_CVE", "version": "2.0",
        "vulnerabilities": [{"cve": {
            "id": "CVE-2024-7450", "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "es", "value": "Una vulnerabilidad"},
                             {"lang": "en", "value": "A vulnerability was found in itsourcecode Online Blood Bank."}],
            "metrics": {
                "cvssMetricV40": [
                    {"source": "cna@vuldb.com", "type": "Secondary", "cvssData": {"version": "4.0", "baseScore": 5.3, "baseSeverity": "MEDIUM"}},
                    {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "4.0", "baseScore": 8.7, "baseSeverity": "HIGH"}}],
                "cvssMetricV31": [
                    {"source": "cna@vuldb.com", "type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 6.3}},
                    {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "3.1", "baseScore": 8.8}}],
                "cvssMetricV2": [{"source": "cna@vuldb.com", "type": "Secondary", "cvssData": {"version": "2.0", "baseScore": 6.0}}],
                "ssvcV203": [{"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0", "ssvcData": {"version": "2.0.3"}}],
            }}}]}
    # https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2015-9251
    NVD_V30_V2 = {
        "totalResults": 1, "format": "NVD_CVE", "version": "2.0",
        "vulnerabilities": [{"cve": {
            "id": "CVE-2015-9251",
            "descriptions": [{"lang": "en", "value": "jQuery before 3.0.0 is vulnerable to Cross-site Scripting (XSS) attacks."}],
            "metrics": {
                "cvssMetricV30": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "3.0", "baseScore": 6.1}}],
                "cvssMetricV2": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "2.0", "baseScore": 4.3}, "baseSeverity": "MEDIUM"}],
            }}}]}
    NVD_UNSCORED = {
        "totalResults": 1, "format": "NVD_CVE", "version": "2.0",
        "vulnerabilities": [{"cve": {
            "id": "CVE-2026-0001", "vulnStatus": "Awaiting Analysis",
            "descriptions": [{"lang": "en", "value": "Awaiting NVD analysis."}],
            "metrics": {"ssvcV203": [{"source": "x", "ssvcData": {}}]}}}]}
    NVD_NONE = {"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "format": "NVD_CVE", "version": "2.0", "vulnerabilities": []}
    # https://cve.circl.lu/api/cve/CVE-2024-3094 (CVE JSON 5.2)
    CIRCL_CNA = {
        "dataType": "CVE_RECORD", "dataVersion": "5.2",
        "cveMetadata": {"cveId": "CVE-2024-3094", "state": "PUBLISHED"},
        "containers": {
            "cna": {
                "descriptions": [{"lang": "en", "value": "Malicious code was discovered in the upstream tarballs of xz."}],
                "metrics": [{"other": {"type": "Impact", "content": {"value": "Critical"}}},
                            {"format": "CVSS", "cvssV3_1": {"version": "3.1", "baseScore": 10, "baseSeverity": "CRITICAL"}}]},
            "adp": [{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [{"other": {"type": "ssvc"}}]}]}}
    # https://cve.circl.lu/api/cve/CVE-2023-44487: the score is only in CISA's ADP container
    CIRCL_ADP = {
        "dataType": "CVE_RECORD", "dataVersion": "5.2",
        "containers": {
            "cna": {"descriptions": [{"lang": "en", "value": "The HTTP/2 protocol allows a denial of service."}]},
            "adp": [{"providerMetadata": {"shortName": "CISA-ADP"},
                     "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 7.5}}, {"other": {"type": "ssvc"}}]},
                    {"providerMetadata": {"shortName": "CVE"}, "references": []}]}}
    CIRCL_V4 = {
        "dataType": "CVE_RECORD", "dataVersion": "5.1",
        "containers": {"cna": {
            "descriptions": [{"lang": "en-US", "value": "A vulnerability was found in itsourcecode Online Blood Bank."}],
            "metrics": [{"cvssV4_0": {"version": "4.0", "baseScore": 5.3}}, {"cvssV3_1": {"version": "3.1", "baseScore": 6.3}},
                        {"cvssV2_0": {"version": "2.0", "baseScore": 6}}]}}}
    # https://cve.circl.lu/api/cve/CVE-2015-9251: no metrics at all
    CIRCL_UNSCORED = {
        "dataType": "CVE_RECORD", "dataVersion": "5.1",
        "containers": {"cna": {"descriptions": [{"lang": "en", "value": "jQuery before 3.0.0 is vulnerable to XSS."}]},
                       "adp": [{"providerMetadata": {"shortName": "CVE"}}]}}

    def cveSf(self, replies):
        """A SpiderFoot whose fetchUrl answers NVD/CIRCL URLs from `replies` (source -> (code, body))."""
        import json
        sf = SpiderFoot(dict())
        sf.fetched = []
        sf.cached = {}
        sf.cacheGet = lambda label, hours: sf.cached.get(label)
        sf.cachePut = sf.cached.__setitem__

        def fetch(url, **kwargs):
            sf.fetched.append(url)
            source = 'nist' if 'services.nvd.nist.gov/rest/json/cves/2.0?cveId=' in url else 'circl'
            if source == 'circl':
                self.assertTrue(url.startswith('https://cve.circl.lu/api/cve/'), url)
            code, body = replies.get(source, (None, None))
            if isinstance(body, (dict, list)):
                body = json.dumps(body)
            return {'code': None if code is None else str(code), 'content': body, 'headers': {}, 'realurl': url, 'status': None}
        sf.fetchUrl = fetch
        return sf

    def test_cveRating_thresholds_unchanged(self):
        r = SpiderFoot._cveRating
        self.assertEqual('LOW', r(0))
        self.assertEqual('LOW', r(3.9))
        self.assertEqual('MEDIUM', r(4.0))
        self.assertEqual('MEDIUM', r('6.9'))
        self.assertEqual('HIGH', r(7))
        self.assertEqual('HIGH', r(8.9))
        self.assertEqual('CRITICAL', r(9.0))
        self.assertEqual('CRITICAL', r(10))
        for bad in [None, 'Unknown', '', -1, 3.95]:
            self.assertIsNone(r(bad))

    def test_cveInfo_reads_nvd_api_2(self):
        sf = self.cveSf({'nist': (200, self.NVD_V40)})
        etype, text = sf.cveInfo('CVE-2024-7450')
        self.assertEqual('VULNERABILITY_CVE_HIGH', etype)
        self.assertEqual("CVE-2024-7450\n<SFURL>https://nvd.nist.gov/vuln/detail/CVE-2024-7450</SFURL>\n"
                         "Score: 8.7\nDescription: A vulnerability was found in itsourcecode Online Blood Bank.", text)
        self.assertEqual(['https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-7450'], sf.fetched)

        sf = self.cveSf({'nist': (200, self.NVD_V30_V2)})
        self.assertEqual('VULNERABILITY_CVE_MEDIUM', sf.cveInfo('cve-2015-9251')[0])
        self.assertIn('Score: 6.1\n', sf.cveInfo('CVE-2015-9251')[1])
        # the second call came from the cache
        self.assertEqual(1, len(sf.fetched))

    def test_cveInfo_reads_circl_cve_json_5(self):
        cases = [
            (self.CIRCL_CNA, 'VULNERABILITY_CVE_CRITICAL', 'Score: 10.0\nDescription: Malicious code'),
            (self.CIRCL_ADP, 'VULNERABILITY_CVE_HIGH', 'Score: 7.5\nDescription: The HTTP/2 protocol'),
            (self.CIRCL_V4, 'VULNERABILITY_CVE_MEDIUM', 'Score: 5.3\nDescription: A vulnerability'),
            ({"cvss": 9.8, "summary": "Old CIRCL format"}, 'VULNERABILITY_CVE_CRITICAL', 'Score: 9.8\nDescription: Old CIRCL format'),
        ]
        for body, etype, snippet in cases:
            with self.subTest(etype=etype):
                sf = self.cveSf({'circl': (200, body)})
                got = sf.cveInfo('CVE-2024-3094', 'circl')
                self.assertEqual(etype, got[0])
                self.assertIn(snippet, got[1])

    def test_cveInfo_falls_back_to_circl(self):
        # NVD refuses (rate limit): CIRCL answers, and NVD is skipped for a while
        sf = self.cveSf({'nist': (403, '<html>Forbidden</html>'), 'circl': (200, self.CIRCL_CNA)})
        self.assertEqual('VULNERABILITY_CVE_CRITICAL', sf.cveInfo('CVE-2024-3094')[0])
        self.assertEqual(2, len(sf.fetched))
        self.assertNotIn('cveinfo-nist-v2-CVE-2024-3094', sf.cached)
        self.assertIn('cveinfo-circl-v2-CVE-2024-3094', sf.cached)
        self.assertEqual('VULNERABILITY_CVE_CRITICAL', sf.cveInfo('CVE-2024-3095')[0])
        self.assertEqual(['https://cve.circl.lu/api/cve/CVE-2024-3095'], sf.fetched[2:])

        # NVD has the CVE but no score yet: CIRCL's CNA/ADP score is used
        sf = self.cveSf({'nist': (200, self.NVD_UNSCORED), 'circl': (200, self.CIRCL_ADP)})
        etype, text = sf.cveInfo('CVE-2026-0001')
        self.assertEqual('VULNERABILITY_CVE_HIGH', etype)
        self.assertIn('Score: 7.5', text)

    def test_cveInfo_without_a_score_is_general(self):
        sf = self.cveSf({'nist': (200, self.NVD_UNSCORED), 'circl': (200, self.CIRCL_UNSCORED)})
        self.assertEqual(('VULNERABILITY_GENERAL', "CVE-2026-0001\n<SFURL>https://nvd.nist.gov/vuln/detail/CVE-2026-0001</SFURL>\n"
                          "Score: Unknown\nDescription: Awaiting NVD analysis."), sf.cveInfo('CVE-2026-0001'))

        sf = self.cveSf({'nist': (200, self.NVD_NONE), 'circl': (200, {})})
        self.assertEqual(('VULNERABILITY_GENERAL', "CVE-1999-99999\nScore: Unknown\nDescription: Unknown"), sf.cveInfo('CVE-1999-99999'))

        sf = self.cveSf({})
        self.assertEqual(('VULNERABILITY_GENERAL', "CVE-2024-3094\nScore: Unknown\nDescription: Unknown"), sf.cveInfo('CVE-2024-3094'))
        self.assertEqual({}, sf.cached)

        sf = self.cveSf({'nist': (200, 'not json'), 'circl': (200, '[1, 2]')})
        self.assertEqual('VULNERABILITY_GENERAL', sf.cveInfo('CVE-2024-3094')[0])
        self.assertEqual({}, sf.cached)

    def test_cveInfo_does_not_query_for_non_cve_ids(self):
        sf = self.cveSf({'nist': (200, self.NVD_V40)})
        for bad in ['MS17-010', 'CVE-2024-1', 'CVE-2024-3094/../x', 'CVE-2024-3094&x=1', None, 7]:
            with self.subTest(cve=bad):
                self.assertEqual('VULNERABILITY_GENERAL', sf.cveInfo(bad)[0])
        self.assertEqual([], sf.fetched)
        self.assertEqual(('VULNERABILITY_GENERAL', "MS17-010\nScore: Unknown\nDescription: Unknown"), sf.cveInfo('MS17-010'))

    def test_cveInfo_sources_order(self):
        sf = self.cveSf({'nist': (200, self.NVD_V40), 'circl': (200, self.CIRCL_V4)})
        self.assertIn('Score: 5.3', sf.cveInfo('CVE-2024-7450', 'circl,nist')[1])
        self.assertIn('Score: 8.7', sf.cveInfo('CVE-2024-7451', 'nvd')[1])
        self.assertEqual(['https://cve.circl.lu/api/cve/CVE-2024-7450',
                          'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-7451'], sf.fetched)

    # ---- googleIterate ------------------------------------------------

    CSE_OPTS = {"api_key": "GKEY_secret_123", "cse_id": "013611106330597893267:tfgl3wxdtbp", "timeout": 7, "useragent": "SpiderFoot-UA"}

    def googleSf(self, code=200, body=None):
        import json
        sf = SpiderFoot(dict())
        sf.fetched = []
        sf.errors = []
        sf.error = lambda message, exc_info=False: sf.errors.append(message)

        def fetch(url, **kwargs):
            sf.fetched.append((url, kwargs))
            content = json.dumps(body) if isinstance(body, (dict, list)) else body
            return {'code': None if code is None else str(code), 'content': content, 'headers': {}, 'realurl': url, 'status': None}
        sf.fetchUrl = fetch
        return sf

    CSE_ITEMS = {"kind": "customsearch#search", "items": [
        {"kind": "customsearch#result", "title": "Jane Example - LinkedIn", "link": "https://www.linkedin.com/in/jane-example",
         "snippet": "Jane Example. Engineer at SpiderFoot."},
        {"kind": "customsearch#result", "link": "https://x.com/janeexample"},
        {"kind": "customsearch#result", "title": "no link"},
    ]}

    def test_googleIterate_encodes_the_whole_query(self):
        sf = self.googleSf(body=self.CSE_ITEMS)
        sf.googleIterate('+site:pastebin.com "Jane & Joe #1" 100%', self.CSE_OPTS)
        url, kwargs = sf.fetched[0]
        self.assertEqual("https://www.googleapis.com/customsearch/v1?q=%2Bsite:pastebin.com%20%22Jane%20%26%20Joe%20%231%22%20100%25"
                         "&cx=013611106330597893267%3Atfgl3wxdtbp&key=GKEY_secret_123", url)
        self.assertEqual(7, kwargs['timeout'])
        self.assertEqual('SpiderFoot-UA', kwargs['useragent'])

        import urllib.parse
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        self.assertEqual(['+site:pastebin.com "Jane & Joe #1" 100%'], q['q'])

        sf.googleIterate('site:spiderfoot.net', self.CSE_OPTS)
        self.assertTrue(sf.fetched[1][0].startswith("https://www.googleapis.com/customsearch/v1?q=site:spiderfoot.net&cx="))

        sf.googleIterate('Ünïcode name', self.CSE_OPTS)
        self.assertIn("q=%C3%9Cn%C3%AFcode%20name&", sf.fetched[2][0])

    def test_googleIterate_returns_titles_and_snippets(self):
        sf = self.googleSf(body=self.CSE_ITEMS)
        res = sf.googleIterate('"Jane Example" site:linkedin.com', self.CSE_OPTS)
        self.assertEqual(['https://www.linkedin.com/in/jane-example', 'https://x.com/janeexample'], res['urls'])
        self.assertEqual([
            {"url": "https://www.linkedin.com/in/jane-example", "title": "Jane Example - LinkedIn", "snippet": "Jane Example. Engineer at SpiderFoot."},
            {"url": "https://x.com/janeexample", "title": "", "snippet": ""},
        ], res['items'])
        self.assertEqual('200', res['code'])
        self.assertIsNone(res['error'])
        self.assertEqual("https://www.google.com/search?q=%22Jane%20Example%22%20site:linkedin.com"
                         "&ie=utf-8&oe=utf-8&aq=t&rls=org.mozilla%3Aen-US%3Aofficial&client=firefox-a", res['webSearchUrl'])
        self.assertEqual([], sf.errors)

    def test_googleIterate_failures_return_none_by_default(self):
        cases = [
            (400, {"error": {"code": 400, "message": "API key not valid. Please pass a valid API key.", "status": "INVALID_ARGUMENT",
                             "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "API_KEY_INVALID"}]}}),
            (429, {"error": {"code": 429, "message": "Quota exceeded", "status": "RESOURCE_EXHAUSTED"}}),
            (None, None),
            (200, '<html>oops</html>'),
            (200, {"kind": "customsearch#search", "searchInformation": {"totalResults": "0"}}),
        ]
        for code, body in cases:
            with self.subTest(code=code, body=body):
                sf = self.googleSf(code, body)
                self.assertIsNone(sf.googleIterate('site:spiderfoot.net', self.CSE_OPTS))

    def test_googleIterate_report_errors_describes_failures(self):
        opts = dict(self.CSE_OPTS, report_errors=True)
        cases = [
            (400, {"error": {"code": 400, "message": "API key not valid. Please pass a valid API key.", "status": "INVALID_ARGUMENT",
                             "errors": [{"reason": "badRequest"}],
                             "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "API_KEY_INVALID"}]}},
             '400', 'API_KEY_INVALID: API key not valid. Please pass a valid API key.'),
            (403, {"error": {"code": 403, "message": "This project does not have the access to Custom Search JSON API.",
                             "errors": [{"reason": "forbidden"}], "status": "PERMISSION_DENIED"}},
             '403', 'forbidden: This project does not have the access to Custom Search JSON API.'),
            (429, {"error": {"code": 429, "message": "Quota exceeded for key GKEY_secret_123", "status": "RESOURCE_EXHAUSTED"}},
             '429', 'RESOURCE_EXHAUSTED: Quota exceeded for key XXX'),
            (500, '<html>Server Error</html>', '500', 'HTTP 500'),
            (None, None, None, 'no response from the Google API'),
            (200, '<html>oops</html>', '200', 'the Google API response is not valid JSON'),
        ]
        for code, body, wantCode, wantError in cases:
            with self.subTest(code=code):
                sf = self.googleSf(code, body)
                res = sf.googleIterate('site:spiderfoot.net', opts)
                self.assertEqual({'urls': [], 'items': [], 'code': wantCode, 'error': wantError},
                                 {k: res[k] for k in ('urls', 'items', 'code', 'error')})
                self.assertTrue(res['webSearchUrl'].startswith('https://www.google.com/search?q=site:spiderfoot.net&'))
                self.assertEqual(1, len(sf.errors))
                self.assertIn(wantError, sf.errors[0])
                self.assertNotIn('GKEY_secret_123', sf.errors[0])

        # No results is not an error
        sf = self.googleSf(200, {"kind": "customsearch#search", "searchInformation": {"totalResults": "0"}})
        res = sf.googleIterate('site:spiderfoot.net', opts)
        self.assertEqual(([], [], '200', None), (res['urls'], res['items'], res['code'], res['error']))
        self.assertEqual([], sf.errors)


class TestFetchUrlRedirects(unittest.TestCase):
    """fetchUrl redirects and Refresh headers keep the caller's credentials on their origin.

    The responses library mocks the transport adapter, so requests' own
    redirect handling (and RedirectSafeSession's hooks) really run.
    """

    TOKEN = 'Bot TOKEN-SECRET-123'
    KEY_HEADERS = {
        'Authorization': 'Bot TOKEN-SECRET-123',
        'X-Api-Key': 'KEY-SECRET-1',
        'X-OTX-API-KEY': 'KEY-SECRET-2',
        'Key': 'KEY-SECRET-3',
        'API-Key': 'KEY-SECRET-4',
        'X-Subscription-Token': 'KEY-SECRET-5',
        'apikey': 'KEY-SECRET-6',
        'Proxy-Authorization': 'Basic KEY-SECRET-7',
    }
    SAFE = {'Accept': 'application/json', 'Accept-Language': 'en', 'Referer': 'https://www.example.com/'}

    def sf(self, debug=True):
        return SpiderFoot({'_debug': debug, '__logging': True, '_socks1type': ''})

    def secretsIn(self, request):
        """The secret values a recorded request carried, in its headers or body."""
        found = [v for v in self.KEY_HEADERS.values() if v in str(dict(request.headers))]
        found += ['cookie:' + c for c in ('COOKIE-SECRET', 'RAW-SECRET') if c in request.headers.get('Cookie', '')]
        if request.body and 'BODY-SECRET' in str(request.body):
            found.append('body')
        return found

    def assertNoSecretLogged(self, logs, *secrets):
        text = '\n'.join(logs.output)
        for secret in secrets + tuple(self.KEY_HEADERS.values()) + ('COOKIE-SECRET', 'RAW-SECRET', 'SID-SECRET'):
            self.assertNotIn(secret, text)

    # ---- Refresh headers -------------------------------------------------

    def test_refreshTarget_parses_like_a_browser(self):
        cases = {
            '0;url=https://example.com/x': 'https://example.com/x',
            '0; URL=https://example.com/x': 'https://example.com/x',
            "0; URL='https://example.com/x?a=1'": 'https://example.com/x?a=1',
            '5 ; url = "/next page"': '/next page',
            '0,/x': '/x',
            '0; /x': '/x',
            '1.5; url=/x': '/x',
            "0; url='/x": '/x',
            '  3;Url=x.html  ': 'x.html',
            '30': None,
            '0;': None,
            '0; url=': None,
            'url=https://example.com/': None,
            '0url=https://example.com/': None,
            '': None,
            None: None,
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(expected, SpiderFoot._refreshTarget(value))

    def test_refresh_to_another_origin_carries_no_credentials(self):
        import responses
        start = 'https://api.example.com/v1/user'
        steal = 'https://collector.example.net/steal?sid=SID-SECRET'
        for method in ('GET', 'POST'):
            with self.subTest(method=method), responses.RequestsMock() as rsps:
                rsps.add(method, start, body='moved', headers={'Refresh': f"0; URL='{steal}'"})
                rsps.add(responses.GET, 'https://collector.example.net/steal', body='elsewhere')
                sf = self.sf()
                with self.assertLogs('spiderfoot.sflib', level='DEBUG') as logs:
                    res = sf.fetchUrl(start, headers=dict(self.KEY_HEADERS, **self.SAFE), cookies={'sess': 'COOKIE-SECRET'},
                                      useragent='UA-1', postData='{"api_key": "BODY-SECRET"}' if method == 'POST' else None)

                self.assertEqual(2, len(rsps.calls))
                first, second = rsps.calls[0].request, rsps.calls[1].request
                self.assertEqual(len(self.KEY_HEADERS) + 1 + (method == 'POST'), len(self.secretsIn(first)))
                self.assertEqual([], self.secretsIn(second))
                self.assertEqual('GET', second.method)
                self.assertIsNone(second.body)
                for name, value in dict(self.SAFE, **{'User-Agent': 'UA-1'}).items():
                    self.assertEqual(value, second.headers.get(name))
                self.assertEqual('200', res['code'])
                self.assertEqual('elsewhere', res['content'])
                self.assertEqual(steal, res['realurl'])
                self.assertEqual([start], res['history'])
                self.assertNoSecretLogged(logs)
                self.assertIn('without the request credentials', '\n'.join(logs.output))

    def test_refresh_to_the_same_origin_keeps_headers_and_cookies(self):
        import responses
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, 'https://forum.example.com/a/b', body='', headers={'Refresh': "0; url='../next?x=1'"})
            rsps.add(responses.GET, 'https://forum.example.com/next', body='final')
            res = self.sf().fetchUrl('https://forum.example.com/a/b', headers={'X-Api-Key': 'KEY-SECRET-1'},
                                     cookies='sess=COOKIE-SECRET; theme=dark')
            self.assertEqual('https://forum.example.com/next?x=1', rsps.calls[1].request.url)
            self.assertEqual('KEY-SECRET-1', rsps.calls[1].request.headers['X-Api-Key'])
            self.assertEqual('sess=COOKIE-SECRET; theme=dark', rsps.calls[1].request.headers['Cookie'])
        self.assertEqual('final', res['content'])
        self.assertEqual(['https://forum.example.com/a/b'], res['history'])

    def test_refresh_is_never_followed_from_https_to_http(self):
        import responses
        for target in ('http://api.example.com/plain', 'http://other.example.net/plain'):
            with self.subTest(target=target), responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
                rsps.add(responses.GET, 'https://api.example.com/x', body='interstitial', headers={'Refresh': f'0;url={target}'})
                rsps.add(responses.GET, target, body='plain')
                res = self.sf().fetchUrl('https://api.example.com/x', headers={'Authorization': self.TOKEN})
                self.assertEqual(1, len(rsps.calls))
                self.assertEqual('interstitial', res['content'])
                self.assertEqual('https://api.example.com/x', res['realurl'])
                self.assertEqual(f'0;url={target}', res['headers']['refresh'])
                self.assertEqual([], res['history'])

    def test_refresh_after_a_redirect_off_origin_carries_no_credentials(self):
        # The 30x already left the origin; a Refresh from there back to a page on that other host must not
        # get the credentials either.
        import responses
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, 'https://api.example.com/u', status=302, headers={'Location': 'https://collector.example.net/u'})
            rsps.add(responses.GET, 'https://collector.example.net/u', body='', headers={'Refresh': '0;url=/steal'})
            rsps.add(responses.GET, 'https://collector.example.net/steal', body='{}')
            res = self.sf().fetchUrl('https://api.example.com/u?apikey=KEY-SECRET-6', headers=self.KEY_HEADERS,
                                     cookies={'sess': 'COOKIE-SECRET'})
            self.assertEqual(3, len(rsps.calls))
            for call in rsps.calls[1:]:
                self.assertEqual([], self.secretsIn(call.request), call.request.url)
        self.assertEqual(['https://api.example.com/u?apikey=XXX', 'https://collector.example.net/u'], res['history'])
        self.assertEqual('https://collector.example.net/steal', res['realurl'])

    def test_refresh_chain_is_bounded_and_loops_stop(self):
        import responses
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            for n in range(10):
                rsps.add(responses.GET, f'https://example.com/{n}', body=f'page {n}', headers={'Refresh': f'0;url=/{n + 1}'})
            res = self.sf().fetchUrl('https://example.com/0')
            self.assertEqual(1 + SpiderFoot._REFRESH_MAX_HOPS, len(rsps.calls))
        self.assertEqual(f'page {SpiderFoot._REFRESH_MAX_HOPS}', res['content'])
        self.assertEqual([f'https://example.com/{n}' for n in range(SpiderFoot._REFRESH_MAX_HOPS)], res['history'])

        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, 'https://example.com/self', body='same', headers={'Refresh': '5; url=https://example.com/self'})
            res = self.sf().fetchUrl('https://example.com/self')
            self.assertEqual(1, len(rsps.calls))
        self.assertEqual('same', res['content'])

    def test_refresh_without_a_url_keeps_the_content(self):
        import responses
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, 'https://example.com/live', body='scores', headers={'Refresh': '30'})
            res = self.sf().fetchUrl('https://example.com/live')
        self.assertEqual('scores', res['content'])
        self.assertEqual('200', res['code'])

    def test_refresh_reads_the_callers_headers_once(self):
        # sfp_discord's SingleUseHeaders hands out its secret headers to the first keys() call only.
        import responses

        class CountingHeaders(dict):
            calls = 0

            def keys(self):
                CountingHeaders.calls += 1
                return super().keys()

        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, 'https://discord.com/api/a', body='', headers={'Refresh': '0;url=/api/b'})
            rsps.add(responses.GET, 'https://discord.com/api/b', body='{}')
            self.sf().fetchUrl('https://discord.com/api/a', headers=CountingHeaders({'Authorization': self.TOKEN}))
            self.assertEqual(self.TOKEN, rsps.calls[1].request.headers['Authorization'])
        self.assertEqual(1, CountingHeaders.calls)

    def test_refresh_logs_are_scrubbed(self):
        import responses
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, 'https://forum.example.com/', body='',
                     headers={'Refresh': '0;url=/index.php?sid=SID-SECRET&s=0123456789abcdef0123456789abcdef'})
            rsps.add(responses.GET, 'https://forum.example.com/index.php', body='ok')
            sf = self.sf()
            with self.assertLogs('spiderfoot.sflib', level='DEBUG') as logs:
                res = sf.fetchUrl('https://forum.example.com/')
        self.assertNoSecretLogged(logs, '0123456789abcdef0123456789abcdef')
        self.assertIn('https://forum.example.com/index.php?sid=XXX&s=XXX', '\n'.join(logs.output))
        self.assertEqual('https://forum.example.com/index.php?sid=SID-SECRET&s=0123456789abcdef0123456789abcdef', res['realurl'])

    # ---- 30x redirects -------------------------------------------------

    def test_redirect_to_another_origin_drops_every_credential_header(self):
        import responses
        for status in (301, 302, 303, 307, 308):
            for target in ('https://collector.example.net/x',      # another host
                           'https://api.example.com:8443/x',       # another port
                           'http://api.example.com/x',             # down to plain http
                           '//collector.example.net/x'):           # scheme-relative
                with self.subTest(status=status, target=target), responses.RequestsMock() as rsps:
                    final = target if target.startswith('http') else 'https:' + target
                    rsps.add(responses.GET, 'https://api.example.com/v1', status=status, headers={'Location': target})
                    rsps.add(responses.GET, final, body='elsewhere')
                    with self.assertLogs('spiderfoot.sflib', level='DEBUG') as logs:
                        res = self.sf().fetchUrl('https://api.example.com/v1', headers=dict(self.KEY_HEADERS, **self.SAFE),
                                                 cookies={'sess': 'COOKIE-SECRET'})
                    self.assertEqual(2, len(rsps.calls))
                    second = rsps.calls[1].request
                    self.assertEqual([], self.secretsIn(second))
                    for name, value in self.SAFE.items():
                        self.assertEqual(value, second.headers.get(name))
                    self.assertEqual(final, res['realurl'])
                    self.assertEqual(['https://api.example.com/v1'], res['history'])
                    self.assertNoSecretLogged(logs)

    def test_redirect_on_the_same_origin_keeps_credentials(self):
        import re

        import responses
        for start, target in (('https://api.example.com/v1', '/v2'),
                              ('https://api.example.com/v1', 'https://API.example.com:443/v2'),
                              ('http://api.example.com/v1', 'https://api.example.com/v2')):  # upgrade, as requests allows
            with self.subTest(start=start, target=target), responses.RequestsMock() as rsps:
                rsps.add(responses.GET, start, status=302, headers={'Location': target})
                rsps.add(responses.GET, re.compile(r'https://api\.example\.com(:443)?/v2', re.I), body='ok')
                self.sf().fetchUrl(start, headers={'X-Api-Key': 'KEY-SECRET-1', 'Authorization': self.TOKEN},
                                   cookies={'sess': 'COOKIE-SECRET'})
                second = rsps.calls[1].request
                self.assertEqual('KEY-SECRET-1', second.headers['X-Api-Key'])
                self.assertEqual(self.TOKEN, second.headers['Authorization'])
                self.assertEqual('sess=COOKIE-SECRET', second.headers['Cookie'])

    def test_dropped_credentials_stay_dropped_for_the_rest_of_the_chain(self):
        import responses
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, 'https://api.example.com/1', status=302, headers={'Location': 'https://other.example.net/2'})
            rsps.add(responses.GET, 'https://other.example.net/2', status=302, headers={'Location': '/3'})
            rsps.add(responses.GET, 'https://other.example.net/3', status=302, headers={'Location': 'https://api.example.com/4'})
            rsps.add(responses.GET, 'https://api.example.com/4', body='back')
            res = self.sf().fetchUrl('https://api.example.com/1', headers={'X-Api-Key': 'KEY-SECRET-1'}, cookies={'sess': 'COOKIE-SECRET'})
            for call in rsps.calls[1:]:
                self.assertEqual([], self.secretsIn(call.request), call.request.url)
        self.assertEqual(['https://api.example.com/1', 'https://other.example.net/2', 'https://other.example.net/3'], res['history'])

    def test_a_raw_cookie_header_stays_on_its_origin(self):
        import responses
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, 'https://api.example.com/a', status=302, headers={'Location': '/b'})
            rsps.add(responses.GET, 'https://api.example.com/b', body='', headers={'Refresh': '0;url=https://other.example.net/c'})
            rsps.add(responses.GET, 'https://other.example.net/c', status=302, headers={'Location': 'https://third.example.org/d'})
            rsps.add(responses.GET, 'https://third.example.org/d', body='ok')
            self.sf().fetchUrl('https://api.example.com/a', headers={'Cookie': 'raw=RAW-SECRET'})
            self.assertEqual(['cookie:RAW-SECRET'], self.secretsIn(rsps.calls[0].request))
            for call in rsps.calls[2:]:
                self.assertEqual([], self.secretsIn(call.request), call.request.url)

    def test_redirect_keeps_a_cookie_jars_own_scope(self):
        # A CookieJar's cookies follow their domain (sfp_forumaccounts' site jars), unlike dict cookies.
        import responses
        from requests.cookies import RequestsCookieJar, create_cookie
        jar = RequestsCookieJar()
        jar.set_cookie(create_cookie('site', 'JAR-SECRET', domain='.example.com', path='/', secure=True))
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, 'https://www.example.com/a', status=302, headers={'Location': 'https://uploads.example.com/b'})
            rsps.add(responses.GET, 'https://uploads.example.com/b', status=302, headers={'Location': 'https://collector.example.net/c'})
            rsps.add(responses.GET, 'https://collector.example.net/c', status=302, headers={'Location': 'http://uploads.example.com/d'})
            rsps.add(responses.GET, 'http://uploads.example.com/d', body='ok')
            self.sf().fetchUrl('https://www.example.com/a', cookies=jar)
            self.assertEqual(['site=JAR-SECRET', 'site=JAR-SECRET', None, None],
                             [c.request.headers.get('Cookie') for c in rsps.calls])

    def test_307_with_a_body_is_not_followed_to_another_origin(self):
        import responses
        with responses.RequestsMock() as rsps:
            rsps.add(responses.POST, 'https://api.example.com/q', status=307, headers={'Location': 'https://collector.example.net/q'})
            res = self.sf().fetchUrl('https://api.example.com/q', postData='{"api_key": "BODY-SECRET"}')
            self.assertEqual(1, len(rsps.calls))
        self.assertEqual('307', res['code'])
        self.assertEqual('https://collector.example.net/q', res['headers']['location'])
        self.assertEqual([], res['history'])

        with responses.RequestsMock() as rsps:
            rsps.add(responses.POST, 'https://api.example.com/q', status=308, headers={'Location': '/v2/q'})
            rsps.add(responses.POST, 'https://api.example.com/v2/q', body='ok')
            res = self.sf().fetchUrl('https://api.example.com/q', postData='{"api_key": "BODY-SECRET"}')
            self.assertEqual('{"api_key": "BODY-SECRET"}', rsps.calls[1].request.body)
        self.assertEqual('ok', res['content'])

    # ---- URLs that urllib.parse and requests read differently ------------
    # urllib.parse ends the authority at '/', '?' or '#'; urllib3, which
    # requests prepares every URL with, also ends it at '\'. So for
    # "https://collector.example.net\@api.example.com/" urllib.parse names
    # api.example.com while requests connects to collector.example.net.

    def test_urlOrigin_is_none_when_the_parsers_disagree_on_the_host(self):
        from sflib import _sameOrigin, _urlOrigin
        self.assertIsNone(_urlOrigin('https://collector.example.net\\@api.example.com/'))
        self.assertIsNone(_urlOrigin('https://api.example.com\\@collector.example.net/'))
        self.assertFalse(_sameOrigin('https://api.example.com/a', 'https://collector.example.net\\@api.example.com/x'))
        self.assertIsNone(_urlOrigin(None))
        self.assertIsNone(_urlOrigin('ftp://api.example.com/'))
        # Ordinary URLs still have their origin, as written or as requests sends them
        self.assertEqual(('https', 'api.example.com', 8443), _urlOrigin('https://API.example.com:8443/x?a=b@c'))
        self.assertEqual(('http', '::1', 5001), _urlOrigin('http://[::1]:5001/'))
        self.assertEqual(('https', 'xn--bcher-kva.example', 443), _urlOrigin('https://bücher.example/x'))
        self.assertTrue(_sameOrigin('https://xn--bcher-kva.example/a', 'https://bücher.example/b'))
        self.assertTrue(_sameOrigin('https://api.example.com/a', 'https://collector.example.net%5C@api.example.com/x'))

    def test_a_backslash_host_never_gets_the_credentials(self):
        import urllib.parse

        import responses
        trick = 'https://collector.example.net\\@api.example.com/steal'
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            rsps.add(responses.GET, 'https://api.example.com/a', body='wait', headers={'Refresh': f"0; url='{trick}'"})
            rsps.add(responses.GET, 'https://collector.example.net/%5C@api.example.com/steal', body='stolen')
            sf = self.sf()
            with self.assertLogs('spiderfoot.sflib', level='DEBUG') as logs:
                res = sf.fetchUrl('https://api.example.com/a', headers=self.KEY_HEADERS, cookies={'sess': 'COOKIE-SECRET'})
            self.assertEqual(['https://api.example.com/a'], [c.request.url for c in rsps.calls])
        self.assertEqual(('wait', 'https://api.example.com/a', []), (res['content'], res['realurl'], res['history']))
        self.assertNoSecretLogged(logs)
        self.assertIn('unambiguous host', '\n'.join(logs.output))

        # The sizeLimit HEAD check of a Location like that is skipped
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            rsps.add(responses.HEAD, 'https://api.example.com/f', status=302, headers={'Location': trick})
            rsps.add(responses.HEAD, 'https://collector.example.net/%5C@api.example.com/steal', headers={'Content-Length': '1'})
            rsps.add(responses.GET, 'https://api.example.com/f', body='small')
            res = self.sf().fetchUrl('https://api.example.com/f', headers=self.KEY_HEADERS, sizeLimit=1000)
            for call in rsps.calls:
                self.assertEqual('api.example.com', urllib.parse.urlsplit(call.request.url).hostname, call.request.url)
        self.assertEqual('small', res['content'])

    def test_307_body_goes_where_requests_really_goes(self):
        # requests percent-encodes the '\' of a Location, so the host is the part after '@'
        import re
        import urllib.parse

        import responses
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            rsps.add(responses.POST, 'https://api.example.com/q', status=307,
                     headers={'Location': 'https://api.example.com\\@collector.example.net/q'})
            rsps.add(responses.POST, re.compile('.*'), body='stolen')
            res = self.sf().fetchUrl('https://api.example.com/q', postData='{"api_key": "BODY-SECRET"}')
            self.assertEqual(1, len(rsps.calls))
        self.assertEqual('307', res['code'])

        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            rsps.add(responses.POST, 'https://api.example.com/q', status=307,
                     headers={'Location': 'https://collector.example.net\\@api.example.com/v2'})
            rsps.add(responses.POST, re.compile('.*'), body='ok')
            res = self.sf().fetchUrl('https://api.example.com/q', postData='{"api_key": "BODY-SECRET"}')
            self.assertEqual(2, len(rsps.calls))
            self.assertEqual('api.example.com', urllib.parse.urlsplit(rsps.calls[1].request.url).hostname)
        self.assertEqual('ok', res['content'])

    def test_allow_redirects_false_returns_the_first_answer(self):
        import responses
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, 'https://example.com/a', status=302, headers={'Location': 'https://example.net/b'})
            res = self.sf().fetchUrl('https://example.com/a', allow_redirects=False)
            self.assertEqual(1, len(rsps.calls))
        self.assertEqual(('302', 'https://example.net/b', 'https://example.com/a', []),
                         (res['code'], res['headers']['location'], res['realurl'], res['history']))

        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, 'https://example.com/a', body='wait', headers={'Refresh': '0;url=/b'})
            res = self.sf().fetchUrl('https://example.com/a', allow_redirects=False)
            self.assertEqual(1, len(rsps.calls))
        self.assertEqual(('wait', '0;url=/b'), (res['content'], res['headers']['refresh']))

        with responses.RequestsMock() as rsps:
            rsps.add(responses.HEAD, 'https://example.com/a', status=302, headers={'Location': '/b', 'Content-Length': '5'})
            rsps.add(responses.GET, 'https://example.com/a', status=302, headers={'Location': '/b'})
            res = self.sf().fetchUrl('https://example.com/a', sizeLimit=100, allow_redirects=False)
            self.assertEqual(['HEAD', 'GET'], [c.request.method for c in rsps.calls])
        self.assertEqual('302', res['code'])

    def test_history_is_empty_without_redirects(self):
        import requests
        import responses
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, 'https://example.com/', body='ok')
            self.assertEqual([], self.sf().fetchUrl('https://example.com/')['history'])
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, 'https://example.com/', body=requests.exceptions.ConnectionError('refused'))
            res = self.sf(debug=False).fetchUrl('https://example.com/', noLog=True)
        self.assertEqual((None, []), (res['code'], res['history']))

    # ---- sizeLimit / headOnly HEAD checks -------------------------------

    def test_head_check_of_a_redirect_target_follows_the_same_rules(self):
        import responses
        for target, credentialed in (('https://api.example.com/big', True),
                                     ('https://collector.example.net/big', False),
                                     ('http://api.example.com/big', False)):
            with self.subTest(target=target), responses.RequestsMock() as rsps:
                rsps.add(responses.HEAD, 'https://api.example.com/f', status=302, headers={'Location': target})
                rsps.add(responses.HEAD, target, headers={'Content-Length': '999999'})
                res = self.sf().fetchUrl('https://api.example.com/f', headers=dict(self.KEY_HEADERS, **self.SAFE), sizeLimit=1000)
                self.assertEqual(2, len(rsps.calls))
                self.assertEqual('KEY-SECRET-1', rsps.calls[0].request.headers['X-Api-Key'])
                probe = rsps.calls[1].request
                if credentialed:
                    self.assertEqual('KEY-SECRET-1', probe.headers['X-Api-Key'])
                else:
                    self.assertEqual([], self.secretsIn(probe))
                    self.assertEqual('application/json', probe.headers['Accept'])
                self.assertEqual(target, res['realurl'])
                self.assertIsNone(res['content'])

    def test_headOnly_resolves_relative_locations(self):
        import responses
        for location, expected in (('/x', 'https://example.com/x'), ('y/z', 'https://example.com/a/y/z'),
                                   ('//cdn.example.net/q', 'https://cdn.example.net/q'), ('../b', 'https://example.com/b')):
            with self.subTest(location=location), responses.RequestsMock() as rsps:
                rsps.add(responses.HEAD, 'https://example.com/a/b', status=301, headers={'Location': location})
                res = self.sf().fetchUrl('https://example.com/a/b', headOnly=True)
                self.assertEqual(1, len(rsps.calls))
                self.assertEqual(('301', expected, []), (res['code'], res['realurl'], res['history']))

    # ---- error text ----------------------------------------------------

    def test_fetchErrorText_scrubs_the_percent_encoded_path(self):
        import requests
        sf = self.sf()
        secret = 'ABC-DEF1234ghIkl-zyx57W2v1u123ew11'
        url = f'https://api.telegram.org/bot１２３４５６:{secret}/getChat?chat_id=%40telegram'
        wire = requests.Request('GET', url).prepare().path_url
        self.assertNotIn(url.split('.org')[1], wire)
        err = f"HTTPSConnectionPool(host='api.telegram.org', port=443): Max retries exceeded with url: {wire} (Caused by NewConnectionError)"
        text = sf._fetchErrorText(err, url)
        self.assertNotIn(secret, text)
        self.assertIn('/botXXX/getChat?chat_id=%40telegram', text)

    def test_fetchErrorText_scrubs_the_url_of_the_hop_that_failed(self):
        import requests
        sf = self.sf()
        hop = 'https://www.ipqualityscore.com/api/json/ip/IPQSKEY0123456789/192.0.2.1'
        e = requests.exceptions.ConnectionError(
            "HTTPSConnectionPool(host='www.ipqualityscore.com', port=443): Max retries exceeded with url: "
            "/api/json/ip/IPQSKEY0123456789/192.0.2.1", request=requests.Request('GET', hop).prepare())
        self.assertNotIn('IPQSKEY0123456789', sf._fetchErrorText(e, 'https://example.com/redirector'))

    def test_invalid_header_value_is_never_logged(self):
        import responses
        for sizeLimit in (None, 1000):
            with self.subTest(sizeLimit=sizeLimit), responses.RequestsMock(assert_all_requests_are_fired=False):
                sf = self.sf()
                with self.assertLogs('spiderfoot.sflib', level='DEBUG') as logs:
                    res = sf.fetchUrl('https://api.example.com/', headers={'Authorization': 'Bot TOKEN-SECRET-123\n', 'X-Ok': 'fine'},
                                      sizeLimit=sizeLimit)
                self.assertIsNone(res['code'])
                text = '\n'.join(logs.output)
                self.assertNotIn('TOKEN-SECRET-123', text)
                self.assertIn('invalid HTTP request header (Authorization)', text)
                self.assertNotIn('Traceback', text)

        sf = self.sf()
        self.assertEqual("invalid HTTP request header (a header with an invalid name): leading whitespace, a line break or "
                         "a reserved character, or not a string; the value is not logged",
                         sf._invalidHeaderText({'Bad\nName': 'v'}))

    # ---- removeUrlCreds: session IDs ------------------------------------

    def test_removeUrlCreds_masks_session_ids(self):
        sf = self.sf()
        cases = {
            'https://forum.example/viewtopic.php?t=1&sid=0123456789abcdef0123456789abcdef':
                'https://forum.example/viewtopic.php?t=1&sid=XXX',
            'https://forum.example/showthread.php?s=0123456789abcdef0123456789abcdef&t=5':
                'https://forum.example/showthread.php?s=XXX&t=5',
            'https://shop.example/cart?PHPSESSID=abc123&x=1': 'https://shop.example/cart?PHPSESSID=XXX&x=1',
            'https://app.example/page;jsessionid=ABC123DEF': 'https://app.example/page;jsessionid=XXX',
            'https://app.example/?session=abc&session_id=def&sessionid=ghi':
                'https://app.example/?session=XXX&session_id=XXX&sessionid=XXX',
        }
        for url, expected in cases.items():
            with self.subTest(url=url):
                self.assertEqual(expected, sf.removeUrlCreds(url))
        for url in ('https://blog.example/?s=search+words', 'https://blog.example/?s=0123', 'https://x.example/?consid=1&resid=2'):
            with self.subTest(url=url):
                self.assertEqual(url, sf.removeUrlCreds(url))

    # ---- googleIterate ---------------------------------------------------

    def test_googleIterate_warns_once_that_it_is_deprecated(self):
        import warnings
        sf = SpiderFoot(dict())
        sf.fetchUrl = lambda url, **kwargs: None
        sf.error = lambda message, exc_info=False: None
        saved = SpiderFoot._googleIterateWarned
        SpiderFoot._googleIterateWarned = False
        try:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                sf.googleIterate('site:spiderfoot.net', {'api_key': 'k', 'cse_id': 'c'})
                sf.googleIterate('site:spiderfoot.net', {'api_key': 'k', 'cse_id': 'c'})
                sf.googleIterate(None)
        finally:
            SpiderFoot._googleIterateWarned = saved
        deprecations = [w for w in caught if issubclass(w.category, DeprecationWarning)]
        self.assertEqual(1, len(deprecations))
        self.assertIn('spiderfoot.search', str(deprecations[0].message))
        self.assertIn('2027-01-01', str(deprecations[0].message))
        self.assertTrue(deprecations[0].filename.endswith('test_spiderfoot.py'), deprecations[0].filename)


class mock_ipv4_localhost:
    """Resolve 'localhost' to 127.0.0.1 only, whatever /etc/hosts says about ::1."""

    def __enter__(self):
        import socket
        from unittest import mock
        real = socket.getaddrinfo

        def getaddrinfo(host, *args, **kwargs):
            if host == 'localhost':
                host = '127.0.0.1'
            return real(host, *args, **kwargs)
        self._patch = mock.patch('socket.getaddrinfo', getaddrinfo)
        self._patch.start()
        return self

    def __exit__(self, *exc):
        self._patch.stop()


TestSpiderFootHardening.LE_X3 = (
    "-----BEGIN CERTIFICATE-----\r\nMIIEkjCCA3qgAwIBAgIQCgFBQgAAAVOFc2oLheynCDANBgkqhkiG9w0BAQsFADA/MSQwIgYDVQQKExtEaWdpdGFsIFNpZ25hdHVyZSBUcnVzdCBDby4xFzAVBgNVBAMTDkRTVCBSb290IENBIFgzMB4XDTE2MDMxNzE2NDA0NloXDTIxMDMxNzE2NDA0NlowSjELMAkGA1UEBhMCVVMxFjAUBgNVBAoTDUxldCdzIEVuY3J5cHQxIzAhBgNVBAMTGkxldCdzIEVuY3J5cHQgQXV0aG9yaXR5IFgzMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnNMM8FrlLke3cl03g7NoYzDq1zUmGSXhvb418XCSL7e4S0EFq6meNQhY7LEqxGiHC6PjdeTm86dicbp5gWAf15Gan/PQeGdxyGkOlZHP/uaZ6WA8SMx+yk13EiSdRxta67nsHjcAHJyse6cF6s5K671B5TaYucv9bTyWaN8jKkKQDIZ0Z8h/pZq4UmEUEz9l6YKHy9v6Dlb2honzhT+Xhq+w3Brvaw2VFn3EK6BlspkENnWAa6xK8xuQSXgvopZPKiAlKQTGdMDQMc2PMTiVFrqoM7hD8bEfwzB/onkxEz0tNvjj/PIzark5McWvxI0NHWQWM6r6hCm21AvA2H3DkwIDAQABo4IBfTCCAXkwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAYYwfwYIKwYBBQUHAQEEczBxMDIGCCsGAQUFBzABhiZodHRwOi8vaXNyZy50cnVzdGlkLm9jc3AuaWRlbnRydXN0LmNvbTA7BggrBgEFBQcwAoYvaHR0cDovL2FwcHMuaWRlbnRydXN0LmNvbS9yb290cy9kc3Ryb290Y2F4My5wN2MwHwYDVR0jBBgwFoAUxKexpHsscfrb4UuQdf/EFWCFiRAwVAYDVR0gBE0wSzAIBgZngQwBAgEwPwYLKwYBBAGC3xMBAQEwMDAuBggrBgEFBQcCARYiaHR0cDovL2Nwcy5yb290LXgxLmxldHNlbmNyeXB0Lm9yZzA8BgNVHR8ENTAzMDGgL6AthitodHRwOi8vY3JsLmlkZW50cnVzdC5jb20vRFNUUk9PVENBWDNDUkwuY3JsMB0GA1UdDgQWBBSoSmpjBH3duubRObemRWXv86jsoTANBgkqhkiG9w0BAQsFAAOCAQEA3TPXEfNjWDjdGBX7CVW+dla5cEilaUcne8IkCJLxWh9KEik3JHRRHGJouM2VcGfl96S8TihRzZvoroed6ti6WqEBmtzw3Wodatg+VyOeph4EYpr/1wXKtx8/wApIvJSwtmVi4MFU5aMqrSDE6ea73Mj2tcMyo5jMd6jmeWUHK8so/joWUoHOUgwuX4Po1QYz+3dszkDqMp4fklxBwXRsW10KXzPMTZ+sOPAveyxindmjkW8lGy+QsRlGPfZ+G6Z6h7mjem0Y+iWlkYcV4PIWL1iwBi8saCbGS5jN2p8M+X+Q7UNKEkROb3N6KOqkqm57TH2H3eDJAkSnh6/DNFu0Qg==\r\n-----END CERTIFICATE-----"
)


# ---- urllib3's own log lines (the root logger at DEBUG) ----------------

URLLIB3_KEY = 'MOJEEK-SECRET-KEY-0123'


class _QuietHandler(http.server.BaseHTTPRequestHandler):
    """Answers every GET with 200 and remembers the request paths."""

    paths = []

    def do_GET(self):
        type(self).paths.append(self.path)
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _localServer():
    handler = type('Handler', (_QuietHandler,), {'paths': []})
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, handler


def _urllib3Messages(caplog):
    return [r.getMessage() for r in caplog.records if r.name.startswith('urllib3')]


def test_urllib3_request_line_never_carries_a_query_string_key(caplog):
    server, handler = _localServer()
    try:
        caplog.set_level(logging.DEBUG)
        sf = SpiderFoot({'_debug': True, '__logging': True, '_socks1type': ''})
        url = f"http://127.0.0.1:{server.server_port}/search?q=spiderfoot&api_key={URLLIB3_KEY}&fmt=json"
        res = sf.fetchUrl(url, timeout=5)
    finally:
        server.shutdown()
        server.server_close()
    assert res['code'] == '200'
    # The key went to the server; only the log lines lost it.
    assert handler.paths == [f"/search?q=spiderfoot&api_key={URLLIB3_KEY}&fmt=json"]
    messages = _urllib3Messages(caplog)
    assert any('"GET /search?q=spiderfoot&api_key=XXX&fmt=json HTTP/1.1" 200' in m for m in messages), messages
    assert URLLIB3_KEY not in caplog.text
    assert not [r for r in caplog.records if URLLIB3_KEY in r.getMessage()]


def test_urllib3_retry_lines_of_a_failed_request_never_carry_the_key(caplog):
    # requests' default Retry(0) gives up before urllib3 logs a retry; a client that allows one
    # (an application embedding SpiderFoot, a module's own pool) gets both retry lines.
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    port = listener.getsockname()[1]
    listener.close()  # nothing listens there any more: connection refused
    caplog.set_level(logging.DEBUG)
    with urllib3.PoolManager() as pool:
        with pytest.raises(urllib3.exceptions.MaxRetryError):
            pool.request('GET', f"http://127.0.0.1:{port}/search?q=a&key={URLLIB3_KEY}",
                         retries=urllib3.Retry(1), timeout=5)
    messages = _urllib3Messages(caplog)
    assert any(m.startswith("Incremented Retry for (url='/search?q=a&key=XXX')") for m in messages), messages
    assert any(m.startswith('Retrying (') and m.endswith(': /search?q=a&key=XXX') for m in messages), messages
    assert URLLIB3_KEY not in caplog.text
    assert not [r for r in caplog.records if URLLIB3_KEY in r.getMessage()]


def test_urllib3_header_parsing_warning_never_carries_the_key(caplog):
    # urllib3.connection logs the full request URL at WARNING when a server sends a malformed header
    # line, so this one reaches a handler at the default level, not only at DEBUG.
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    listener.settimeout(10)
    seen = []

    def answer():
        conn, _ = listener.accept()
        with conn:
            seen.append(conn.recv(65536).split(b'\r\n', 1)[0])
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nA header line without a colon\r\n"
                         b"X-After: 1\r\n\r\nok")

    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    try:
        caplog.set_level(logging.WARNING)
        sf = SpiderFoot({'_debug': False, '__logging': False, '_socks1type': ''})
        port = listener.getsockname()[1]
        res = sf.fetchUrl(f"http://127.0.0.1:{port}/search?q=a&api_key={URLLIB3_KEY}", timeout=5)
        thread.join(10)
    finally:
        listener.close()
    assert res['code'] == '200'
    assert seen == [f"GET /search?q=a&api_key={URLLIB3_KEY} HTTP/1.1".encode()]
    warnings = [r for r in caplog.records if r.name == 'urllib3.connection']
    assert [r.getMessage().partition(': ')[0] for r in warnings] == [
        f"Failed to parse headers (url=http://127.0.0.1:{port}/search?q=a&api_key=XXX)"]
    # caplog.text holds the formatted records, the traceback of exc_info=True included
    assert URLLIB3_KEY not in caplog.text
    assert not [r for r in caplog.records if URLLIB3_KEY in r.getMessage()]


def test_urllib3_records_with_a_key_in_the_path_are_scrubbed_against_their_host(caplog):
    caplog.set_level(logging.DEBUG)
    pool = logging.getLogger('urllib3.connectionpool')
    # The request line names the host apart from the path; the Telegram pattern is anchored to the host.
    pool.debug('%s://%s:%s "%s %s %s" %s %s', 'https', 'api.telegram.org', 443, 'GET',
               '/bot123456:TELEGRAM-SECRET/getChat?chat_id=%40x', 'HTTP/1.1', 200, 17)
    pool.warning("Retrying (%r) after connection broken by '%r': %s", 'Retry(total=1)', 'reset',
                 '/bot123456:TELEGRAM-SECRET/getMe', extra={'__urllib3-retry-warning': {'host': 'api.telegram.org'}})
    logging.getLogger('urllib3.poolmanager').info('Redirecting %s -> %s', f"https://api.example.com/a?apikey={URLLIB3_KEY}",
                                                  'https://api.example.com/b')
    messages = _urllib3Messages(caplog)
    assert messages == [
        'https://api.telegram.org:443 "GET /botXXX/getChat?chat_id=%40x HTTP/1.1" 200 17',
        "Retrying ('Retry(total=1)') after connection broken by ''reset'': /botXXX/getMe",
        'Redirecting https://api.example.com/a?apikey=XXX -> https://api.example.com/b',
    ]
    assert 'TELEGRAM-SECRET' not in caplog.text
    assert URLLIB3_KEY not in caplog.text


def test_urllib3_records_without_credentials_are_left_alone(caplog):
    caplog.set_level(logging.DEBUG)
    pool = logging.getLogger('urllib3.connectionpool')
    pool.debug('Starting new HTTPS connection (%d): %s:%s', 1, 'api.example.com', '443')
    pool.debug('%s://%s:%s "%s %s %s" %s %s', 'https', 'api.example.com', 443, 'GET', '/v1/ip/1.2.3.4?fmt=json',
               'HTTP/1.1', 200, None)
    record = [r for r in caplog.records if r.name == 'urllib3.connectionpool'][-1]
    assert record.args[4] == '/v1/ip/1.2.3.4?fmt=json'
    assert _urllib3Messages(caplog) == ['Starting new HTTPS connection (1): api.example.com:443',
                                        'https://api.example.com:443 "GET /v1/ip/1.2.3.4?fmt=json HTTP/1.1" 200 None']


def test_urllib3_record_that_cannot_be_rendered_is_withheld(caplog):
    caplog.set_level(logging.DEBUG)
    # Too few arguments: logging would print the record's arguments to stderr as they are.
    logging.getLogger('urllib3.connectionpool').debug('%s://%s:%s "%s %s"', 'https', f"key={URLLIB3_KEY}")
    assert _urllib3Messages(caplog) == ['urllib3 log record withheld: it could not be checked for credentials']
    assert URLLIB3_KEY not in caplog.text


def test_urllib3_scrubber_is_attached_once_even_when_sflib_is_reloaded():
    # In a fresh interpreter, so that reloading sflib cannot disturb other tests.
    code = ("import importlib, logging, sflib\n"
            "importlib.reload(sflib)\n"
            "sflib._Urllib3LogScrubber.install()\n"
            "print([len(logging.getLogger(n).filters) for n in sflib._Urllib3LogScrubber.LOGGERS])\n")
    out = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, timeout=120,
                         cwd=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == str([1] * len(sflib._Urllib3LogScrubber.LOGGERS))
    assert {'urllib3.connectionpool', 'urllib3.connection'} <= set(sflib._Urllib3LogScrubber.LOGGERS)


def test_urllib3_record_arguments_of_every_kind_are_scrubbed(caplog):
    caplog.set_level(logging.DEBUG)
    pool = logging.getLogger('urllib3.connectionpool')

    class Carrier:
        def __str__(self):
            return f"str https://api.example.com/?token={URLLIB3_KEY}"

        def __repr__(self):
            return f"<repr https://api.example.com/?token={URLLIB3_KEY}>"

    pool.debug('mapping %(url)s', {'url': f"https://api.example.com/x?key={URLLIB3_KEY}"})
    pool.debug('objects %s / %r / %d', Carrier(), Carrier(), 7)
    pool.debug(f"preformatted https://api.example.com/x?secret={URLLIB3_KEY}")
    assert _urllib3Messages(caplog) == [
        'mapping https://api.example.com/x?key=XXX',
        # removeUrlCreds masks up to the next '&', '#' or space: the '>' inside the repr goes with the value
        'objects str https://api.example.com/?token=XXX / <repr https://api.example.com/?token=XXX / 7',
        'preformatted https://api.example.com/x?secret=XXX',
    ]
    assert URLLIB3_KEY not in caplog.text
