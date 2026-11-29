# Fixtures (test/unit/modules/fixtures/sfp_neutrinoapi/), taken 2026-11-29:
#   ip_info_1.1.1.1.json              example reply on https://www.neutrinoapi.com/api/ip-info/
#   ip_blocklist_104.244.72.115.json  example reply on https://www.neutrinoapi.com/api/ip-blocklist/
#                                     (sensors list cut to four entries)
#   phone_validate_+6495552000.json   example reply on https://www.neutrinoapi.com/api/phone-validate/
#   host_reputation_listed.json       built from the documented response fields of
#                                     https://www.neutrinoapi.com/api/host-reputation/ (no example is published)
#   error_access_denied.json          real HTTP 403 body of POST https://neutrinoapi.net/ip-info with bad credentials
import unittest
import urllib.parse

from modules.sfp_neutrinoapi import sfp_neutrinoapi
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://neutrinoapi\.net/'
NOT_LISTED = {'is-listed': False, 'list-count': 0, 'blocklists': []}


class TestModuleNeutrinoapi(unittest.TestCase):

    def test_opts(self):
        module = sfp_neutrinoapi()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_neutrinoapi()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_neutrinoapi()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_neutrinoapi()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "400"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_neutrinoapi()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        # TODO: http_codes = ["401", "402", "403", "429", "500", "502", "503"]
        http_codes = ["403"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_neutrinoapi()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_neutrinoapi()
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

    def harness(self, **opts):
        return ModuleHarness(sfp_neutrinoapi, self.default_options,
                             opts={**self.default_options, 'user_id': 'u', 'api_key': 'k', **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_ip_emits_geoinfo_and_blocklist_findings(self):
        with self.harness() as h:
            h.route(API + r'ip-info$', json=fixture_json('sfp_neutrinoapi/ip_info_1.1.1.1.json'), method='POST')
            h.route(API + r'ip-blocklist$', json=fixture_json('sfp_neutrinoapi/ip_blocklist_104.244.72.115.json'), method='POST')
            h.route(API + r'host-reputation$', json=fixture_json('sfp_neutrinoapi/host_reputation_listed.json'), method='POST')

            h.run('IP_ADDRESS', '104.244.72.115')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['Brisbane, Queensland, AU'], h.data('GEOINFO'))
            blocklist = 'NeutrinoAPI - IP Blocklist [104.244.72.115]\nBlocklists: bot, exploit-bot, proxy, spam-bot, tor'
            reputation = 'NeutrinoAPI - Host Reputation [104.244.72.115]\nDNSBLs: Spamhaus ZEN, DroneBL'
            self.assertEqual([blocklist, reputation], h.data('MALICIOUS_IPADDR'))
            self.assertEqual([blocklist, reputation], h.data('BLACKLISTED_IPADDR'))
            self.assertEqual(['104.244.72.115'], h.data('PROXY_HOST'))
            self.assertEqual(['104.244.72.115'], h.data('VPN_HOST'))
            self.assertEqual(['104.244.72.115'], h.data('TOR_EXIT_NODE'))
            self.assertEqual(2, len(h.data('RAW_RIR_DATA')))

            self.assertEqual(['https://neutrinoapi.net/ip-info', 'https://neutrinoapi.net/ip-blocklist',
                              'https://neutrinoapi.net/host-reputation'], h.urls())
            for r in h.requests:
                self.assertEqual('u', r['headers']['User-ID'])
                self.assertEqual('k', r['headers']['API-Key'])
                self.assertNotIn('api-key', r['postData'])
            self.assertEqual({'output-format': ['JSON'], 'ip': ['104.244.72.115'], 'vpn-lookup': ['true']},
                             urllib.parse.parse_qs(h.requests[1]['postData']))

    def test_handleEvent_vpn_only_listing_is_not_malicious(self):
        vpn = {'blocklists': ['vpn'], 'cidr': '198.51.100.7/32', 'ip': '198.51.100.7', 'is-listed': True,
               'is-proxy': False, 'is-tor': False, 'is-vpn': True, 'list-count': 1}
        with self.harness() as h:
            h.route(API + r'ip-info$', json=fixture_json('sfp_neutrinoapi/ip_info_1.1.1.1.json'))
            h.route(API + r'ip-blocklist$', json=vpn)
            h.route(API + r'host-reputation$', json={'host': '198.51.100.7', 'is-listed': False, 'list-count': 0, 'lists': []})

            h.run('IP_ADDRESS', '198.51.100.7')

            self.assertEqual(['198.51.100.7'], h.data('VPN_HOST'))
            self.assertEqual([], h.data('MALICIOUS_IPADDR'))
            self.assertEqual([], h.data('BLACKLISTED_IPADDR'))

    def test_handleEvent_clean_ip_emits_only_geoinfo(self):
        with self.harness() as h:
            h.route(API + r'ip-info$', json=fixture_json('sfp_neutrinoapi/ip_info_1.1.1.1.json'))
            h.route(API + r'ip-blocklist$', json=NOT_LISTED)
            h.route(API + r'host-reputation$', json={'host': '1.1.1.1', 'is-listed': False, 'list-count': 0, 'lists': []})

            h.run('IP_ADDRESS', '1.1.1.1')

            self.assertEqual({'GEOINFO'}, h.types())

    def test_handleEvent_bogon_ip_has_no_geoinfo(self):
        bogon = fixture_json('sfp_neutrinoapi/ip_info_1.1.1.1.json')
        bogon.update({'is-bogon': True, 'city': '', 'region': '', 'country-code': ''})
        with self.harness() as h:
            h.route(API + r'ip-info$', json=bogon)
            h.route(API + r'(ip-blocklist|host-reputation)$', json=NOT_LISTED)

            self.assertEqual([], h.run('IP_ADDRESS', '10.0.0.1'))

    def test_handleEvent_phone_emits_location(self):
        with self.harness() as h:
            h.route(API + r'phone-validate$', json=fixture_json('sfp_neutrinoapi/phone_validate_+6495552000.json'))

            h.run('PHONE_NUMBER', '+6495552000')

            self.assertEqual(['Auckland, New Zealand'], h.data('GEOINFO'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))
            self.assertEqual({'output-format': ['JSON'], 'number': ['+6495552000']},
                             urllib.parse.parse_qs(h.requests[0]['postData']))

    def test_handleEvent_invalid_phone_emits_nothing(self):
        with self.harness() as h:
            h.route(API + r'phone-validate$', json={'valid': False, 'location': '', 'country': ''})
            self.assertEqual([], h.run('PHONE_NUMBER', '+100'))

    def test_handleEvent_access_denied_sets_errorState_and_stops(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_neutrinoapi/error_access_denied.json'), code=403)

            self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_quota_error_sets_errorState(self):
        with self.harness() as h:
            h.route(API, json={'api-error': 2, 'api-error-msg': 'DAILY API LIMIT EXCEEDED'}, code=400)

            self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_api_access_denied_only_disables_that_endpoint(self):
        # Error 10 (no access to this API) and 18 (API deprecated) concern a
        # single endpoint; the other lookups must keep working.
        for code, msg in [(10, 'ACCESS DENIED. PLEASE CONTACT SUPPORT FOR ACCESS TO THIS API'),
                          (18, 'THIS API IS DEPRECATED. PLEASE USE THE LATEST VERSION')]:
            with self.subTest(code=code), self.harness() as h:
                h.route(API + r'ip-info$', json=fixture_json('sfp_neutrinoapi/ip_info_1.1.1.1.json'))
                h.route(API + r'ip-blocklist$', json=NOT_LISTED)
                h.route(API + r'host-reputation$', json={'api-error': code, 'api-error-msg': msg}, code=400)

                h.run('IP_ADDRESS', '1.1.1.1')
                self.assertFalse(h.module.errorState)
                h.run('IP_ADDRESS', '1.0.0.1')

                self.assertFalse(h.module.errorState)
                self.assertEqual(['ip-info', 'ip-blocklist', 'host-reputation', 'ip-info', 'ip-blocklist'],
                                 [u.rsplit('/', 1)[1] for u in h.urls()])
                self.assertEqual(['Brisbane, Queensland, AU', 'Brisbane, Queensland, AU'], h.data('GEOINFO'))

    def test_handleEvent_bad_parameter_and_malformed_replies_are_not_fatal(self):
        bodies = [dict(json={'api-error': 1, 'api-error-msg': 'MISSING OR INVALID PARAMETER'}, code=400),
                  dict(text='<html>502</html>', code=502),
                  dict(json=['x']),
                  dict(text=None, code=None)]
        for body in bodies:
            with self.subTest(body=body), self.harness() as h:
                h.route(API, **body)
                self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
                self.assertFalse(h.module.errorState)

    def test_handleEvent_no_user_id_makes_no_request(self):
        with self.harness(user_id='') as h:
            self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)
