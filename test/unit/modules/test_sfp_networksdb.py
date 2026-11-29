# Fixtures (test/unit/modules/fixtures/sfp_networksdb/):
#   ip_info_2001_5a0_4200.json, ip_geo_8.8.8.8.json, dns_google.com.json and
#   reverse_dns_93.184.216.34.json are the example replies of https://networksdb.io/api/docs as
#   published on 2026-11-29 (the dns and reverse-dns lists cut to four entries, "// truncated" removed)
#   error_wrong_key.json    real HTTP 403 body of POST https://networksdb.io/api/ip-info with a bad key, 2026-11-29
#   error_missing_key.json  real HTTP 400 body of the same request without any key, 2026-11-29
import unittest
import urllib.parse
from unittest import mock

from modules.sfp_networksdb import sfp_networksdb
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', 'edu', '// ===END ICANN DOMAINS===']
API = r'^https://networksdb\.io/api/'
EMPTY = {'total': 0, 'page': 1, 'results': []}


class TestModuleNetworksdb(unittest.TestCase):

    def test_opts(self):
        module = sfp_networksdb()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_networksdb()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_networksdb()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_networksdb()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "400"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_networksdb()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        # TODO: http_codes = ["401", "402", "403", "429", "500", "502", "503"]
        http_codes = ["403", "429"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_networksdb()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_networksdb()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'IP_ADDRESS'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def setUp(self):
        patcher = mock.patch('modules.sfp_networksdb.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, target='spiderfoot.net', target_type='INTERNET_NAME', **opts):
        return ModuleHarness(sfp_networksdb, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k', **opts},
                             target_value=target, target_type=target_type)

    def test_handleEvent_ip_emits_netblock_geoinfo_and_coordinates(self):
        info = fixture_json('sfp_networksdb/ip_info_2001_5a0_4200.json')
        info['ip'] = '8.8.8.8'
        info['network']['cidr'] = '8.8.8.0/24'
        with self.harness() as h:
            h.route(API + r'ip-info$', json=info, method='POST')
            h.route(API + r'ip-geo$', json=fixture_json('sfp_networksdb/ip_geo_8.8.8.8.json'), method='POST')
            h.route(API + r'reverse-dns$', json=EMPTY, method='POST')

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['8.8.8.0/24'], h.data('NETBLOCK_MEMBER'))
            self.assertEqual(['Mountain View, California, United States'], h.data('GEOINFO'))
            self.assertEqual(['37.406, -122.079'], h.data('PHYSICAL_COORDINATES'))
            self.assertEqual(2, len(h.data('RAW_RIR_DATA')))
            self.assertEqual({'NETBLOCK_MEMBER', 'GEOINFO', 'PHYSICAL_COORDINATES', 'RAW_RIR_DATA'}, h.types())
            for e in h.emitted():
                self.assertEqual('8.8.8.8', e.sourceEvent.data)

            self.assertEqual(['https://networksdb.io/api/ip-info', 'https://networksdb.io/api/ip-geo',
                              'https://networksdb.io/api/reverse-dns'], h.urls())
            for r in h.requests:
                self.assertEqual('k', r['headers']['X-Api-Key'])
                self.assertEqual({'ip': ['8.8.8.8']}, urllib.parse.parse_qs(r['postData']))

    def test_handleEvent_ipv6_emits_netblockv6_member(self):
        with self.harness() as h:
            h.route(API + r'ip-info$', json=fixture_json('sfp_networksdb/ip_info_2001_5a0_4200.json'))
            h.route(API + r'(ip-geo|reverse-dns)$', json=EMPTY)

            h.run('IPV6_ADDRESS', '2001:5a0:4200::')

            self.assertEqual(['2001:5a0:4200::/48'], h.data('NETBLOCKV6_MEMBER'))
            self.assertEqual([], h.data('NETBLOCK_MEMBER'))

    def test_handleEvent_reverse_dns_reports_verified_cohosts(self):
        with self.harness(target='example.com') as h:
            h.route(API + r'(ip-info|ip-geo)$', json={})
            h.route(API + r'reverse-dns$', json=fixture_json('sfp_networksdb/reverse_dns_93.184.216.34.json'))
            for host in ['example.com', 'example.edu', 'example.net']:
                h.dns_answer('A', host, ['93.184.216.34'])
            h.dns_answer('A', 'example.org', ['96.7.128.198'])

            h.run('IP_ADDRESS', '93.184.216.34')

            self.assertEqual(['example.com'], h.data('INTERNET_NAME'))
            self.assertEqual(['example.com'], h.data('DOMAIN_NAME'))
            self.assertEqual(['example.edu', 'example.net'], h.data('CO_HOSTED_SITE'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_handleEvent_cohosts_stop_at_maxcohost(self):
        with self.harness(maxcohost=1, verify=False) as h:
            h.route(API + r'(ip-info|ip-geo)$', json={})
            h.route(API + r'reverse-dns$', json=fixture_json('sfp_networksdb/reverse_dns_93.184.216.34.json'))

            h.run('IP_ADDRESS', '93.184.216.34')

            self.assertEqual(['example.com'], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_domain_emits_resolved_addresses(self):
        with self.harness(target='google.com') as h:
            h.route(API + r'dns$', json=fixture_json('sfp_networksdb/dns_google.com.json'), method='POST')

            h.run('DOMAIN_NAME', 'google.com')

            self.assertEqual(['172.217.5.110', '172.217.6.46'], h.data('IP_ADDRESS'))
            self.assertEqual(['2607:f8b0:4005:804::200e', '2607:f8b0:4005:807::200e'], h.data('IPV6_ADDRESS'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))
            self.assertEqual({'domain': ['google.com']}, urllib.parse.parse_qs(h.requests[0]['postData']))

    def test_handleEvent_domain_without_results_emits_nothing(self):
        with self.harness() as h:
            h.route(API + r'dns$', json=EMPTY)

            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))

    def test_handleEvent_wrong_key_sets_errorState_and_stops(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_networksdb/error_wrong_key.json'), code=403)

            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_error_body_and_malformed_json_emit_nothing(self):
        bodies = [dict(text=fixture_text('sfp_networksdb/error_missing_key.json'), code=400),
                  dict(json={'error': 'something went wrong'}),
                  dict(text='<html>gateway timeout</html>', code=504),
                  dict(json=['not', 'an', 'object']),
                  dict(text=None, code=None)]
        for body in bodies:
            with self.subTest(body=body), self.harness() as h:
                h.route(API, **body)
                self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
                self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
                self.assertFalse(h.module.errorState)

    def test_parseApiResponse_401_sets_errorState(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_networksdb()
        module.setup(sf, dict())
        self.assertIsNone(module.parseApiResponse({"code": "401", "content": None}))
        self.assertTrue(module.errorState)

    def test_handleEvent_unexpected_field_types_emit_nothing_and_do_not_crash(self):
        with self.harness() as h:
            h.route(API + r'ip-info$', json={'ip': '8.8.8.8', 'network': 'N/A'})
            h.route(API + r'ip-geo$', json={'ip': '8.8.8.8'})
            h.route(API + r'reverse-dns$', json={'total': 1, 'results': {'example.com': 1}})
            h.route(API + r'dns$', json={'total': 2, 'results': [None, 7, '8.8.8.8', '8.8.8.8']})

            events = h.run('IP_ADDRESS', '8.8.8.8')
            self.assertEqual(['RAW_RIR_DATA', 'RAW_RIR_DATA'], [e.eventType for e in events])

            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(['8.8.8.8'], h.data('IP_ADDRESS'))

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)
