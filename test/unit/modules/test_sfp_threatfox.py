# Fixtures (test/unit/modules/fixtures/sfp_threatfox/):
#   search_ioc_ok.json          the search_ioc example from https://threatfox.abuse.ch/api/ (2026-11-29), trimmed to
#                               one malware sample
#   unauthorized_401.json       real reply to POST https://threatfox-api.abuse.ch/api/v1/ without Auth-Key, 2026-11-29
#   unknown_auth_key_403.json   real reply to the same request with an invalid Auth-Key, 2026-11-29
# The no_result body below is ThreatFox's long-standing reply for an unknown IOC (not shown in the current docs).
import json
import unittest
from unittest import mock

from modules.sfp_threatfox import sfp_threatfox
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

API = r'^https://threatfox-api\.abuse\.ch/api/v1/$'
NO_RESULT = '{"query_status": "no_result", "data": "Your search did not yield any results"}'


class TestModuleThreatfox(unittest.TestCase):

    def test_opts(self):
        module = sfp_threatfox()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_threatfox()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_threatfox()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_threatfox()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        sleep = mock.patch('modules.sfp_threatfox.time.sleep')
        sleep.start()
        self.addCleanup(sleep.stop)

    def harness(self, body=None, code=200, **opts):
        h = ModuleHarness(sfp_threatfox, self.default_options,
                          opts={**self.default_options, 'api_key': 'test-auth-key', **opts},
                          target_value='spiderfoot.net', target_type='INTERNET_NAME')
        h.route(API, text=fixture_text('sfp_threatfox/search_ioc_ok.json') if body is None else body,
                code=code, method='POST')
        return h

    def test_handleEvent_listed_ip(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '139.180.203.104')

            text = ('ThreatFox [139.180.203.104]\n'
                    '<SFURL>https://threatfox.abuse.ch/browse.php?search=ioc:139.180.203.104</SFURL>')
            self.assertEqual([('MALICIOUS_IPADDR', text), ('BLACKLISTED_IPADDR', text)],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual('139.180.203.104', events[0].sourceEvent.data)

            request = h.requests[0]
            self.assertEqual('POST', request['method'])
            self.assertEqual('test-auth-key', request['headers']['Auth-Key'])
            self.assertEqual({'query': 'search_ioc', 'search_term': '139.180.203.104', 'exact_match': True},
                             json.loads(request['postData']))

    def test_handleEvent_listed_affiliate(self):
        with self.harness() as h:
            events = h.run('AFFILIATE_IPADDR', '139.180.203.104')

            self.assertEqual(['MALICIOUS_AFFILIATE_IPADDR', 'BLACKLISTED_AFFILIATE_IPADDR'],
                             [e.eventType for e in events])

    def test_handleEvent_ioc_for_a_longer_address_does_not_match(self):
        # e.g. a wildcard hit for 139.180.203.104:443 when looking up 139.180.203.10
        with self.harness() as h:
            self.assertEqual([], h.run('IP_ADDRESS', '139.180.203.10'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_no_result_and_malformed_replies_emit_nothing(self):
        for body in [NO_RESULT, '{"query_status": "illegal_search_term"}', 'not json', '[]', '',
                     '{"query_status": "ok", "data": []}']:
            with self.subTest(body=body), self.harness(body=body) as h:
                self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
                self.assertFalse(h.module.errorState)

    def test_handleEvent_without_api_key_makes_no_request(self):
        with ModuleHarness(sfp_threatfox, self.default_options, opts=self.default_options) as h:
            self.assertEqual([], h.run('IP_ADDRESS', '139.180.203.104'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)

    def test_handleEvent_rejected_key_sets_errorState(self):
        for code, body in [(401, fixture_text('sfp_threatfox/unauthorized_401.json')),
                           (403, fixture_text('sfp_threatfox/unknown_auth_key_403.json')),
                           (200, fixture_text('sfp_threatfox/unknown_auth_key_403.json'))]:
            with self.subTest(code=code), self.harness(body=body, code=code) as h:
                self.assertEqual([], h.run('IP_ADDRESS', '139.180.203.104'))
                self.assertTrue(h.module.errorState)
                self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_http_failures_set_errorState(self):
        for code in [429, 500]:
            with self.subTest(code=code), self.harness(body='error', code=code) as h:
                self.assertEqual([], h.run('IP_ADDRESS', '139.180.203.104'))
                self.assertTrue(h.module.errorState)

    def test_handleEvent_affiliates_disabled_makes_no_request(self):
        with self.harness(checkaffiliates=False) as h:
            self.assertEqual([], h.run('AFFILIATE_IPADDR', '139.180.203.104'))
            self.assertEqual([], h.requests)
