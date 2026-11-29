# Fixtures (sfp_fraudguard/):
#   ip_v1_docs_example.json - "Get Specific IP Reputation v1" example response,
#                             https://docs.fraudguard.io/ (fetched 2026-11-29).
#   error_401.json          - real reply of https://api.fraudguard.io/ip/8.8.8.8 with invalid
#                             credentials, captured 2026-11-29.
import base64

import unittest

from modules.sfp_fraudguard import sfp_fraudguard
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text, response


class TestModuleFraudguard(unittest.TestCase):

    def test_opts(self):
        module = sfp_fraudguard()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_fraudguard()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_fraudguard()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_fraudguard()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_fraudguard()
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
        return ModuleHarness(sfp_fraudguard, self.default_options,
                             opts={**self.default_options, 'fraudguard_api_key_account': 'user',
                                   'fraudguard_api_key_password': 'pass', 'age_limit_days': 0, **opts},
                             target_value='1.221.157.205', target_type='IP_ADDRESS')

    def test_handleEvent_malicious_ip_should_emit_geoinfo_and_malicious(self):
        with self.harness() as h:
            h.route(r'^https://api\.fraudguard\.io/ip/1\.221\.157\.205$', json=fixture_json('sfp_fraudguard/ip_v1_docs_example.json'))
            h.run('IP_ADDRESS', '1.221.157.205')

            self.assertEqual(['Seoul, Seoul, Republic of Korea'], h.data('GEOINFO'))
            self.assertEqual(['honeypot_tracker (risk level: 5) [1.221.157.205]'], h.data('MALICIOUS_IPADDR'))
            self.assertEqual({'GEOINFO', 'MALICIOUS_IPADDR'}, h.types())
            auth = h.requests[0]['headers']['Authorization']
            self.assertEqual('Basic ' + base64.b64encode(b'user:pass').decode(), auth)

    def test_handleEvent_record_older_than_age_limit_is_skipped(self):
        with self.harness(age_limit_days=90) as h:
            h.route(r'api\.fraudguard\.io/ip/', json=fixture_json('sfp_fraudguard/ip_v1_docs_example.json'))
            self.assertEqual([], h.run('IP_ADDRESS', '1.221.157.205'))

    def test_handleEvent_record_without_discover_date_does_not_crash(self):
        data = dict(fixture_json('sfp_fraudguard/ip_v1_docs_example.json'), discover_date=None)
        with self.harness(age_limit_days=90) as h:
            h.route(r'api\.fraudguard\.io/ip/', json=data)
            h.run('IP_ADDRESS', '1.221.157.205')
            self.assertEqual(1, len(h.data('MALICIOUS_IPADDR')))

    def test_handleEvent_unknown_threat_emits_only_geoinfo(self):
        data = {'isocode': 'US', 'country': 'United States', 'state': 'California', 'city': 'Mountain View',
                'discover_date': '2026-11-01 00:00:00', 'threat': 'unknown', 'risk_level': '1'}
        with self.harness() as h:
            h.route(r'api\.fraudguard\.io/ip/', json=data)
            h.run('IPV6_ADDRESS', '2001:4860:4860::8888')
            self.assertEqual(['California, Mountain View, United States'], h.data('GEOINFO'))
            self.assertEqual([], h.data('MALICIOUS_IPADDR'))

    def test_handleEvent_netblock_creates_ip_events_for_hits(self):
        hit = fixture_json('sfp_fraudguard/ip_v1_docs_example.json')

        def answer(url, kwargs):
            if url.endswith('/1.221.157.205'):
                return response(json_body=hit)
            return response(code=404, content='')

        with self.harness() as h:
            h.route(r'api\.fraudguard\.io/ip/', answer)
            h.run('NETBLOCK_OWNER', '1.221.157.204/30')
            self.assertEqual(4, len(h.requests))
            self.assertEqual(['1.221.157.205'], h.data('IP_ADDRESS'))
            malicious = h.emitted('MALICIOUS_IPADDR')
            self.assertEqual(['honeypot_tracker (risk level: 5) [1.221.157.205]'], [e.data for e in malicious])
            self.assertEqual('IP_ADDRESS', malicious[0].sourceEvent.eventType)

    def test_handleEvent_affiliate_netblock_too_large_is_skipped(self):
        with self.harness(maxsubnet=24) as h:
            self.assertEqual([], h.run('NETBLOCK_MEMBER', '1.221.0.0/16'))
            self.assertEqual([], h.requests)

    def test_handleEvent_invalid_credentials_should_set_errorState(self):
        with self.harness() as h:
            h.route(r'api\.fraudguard\.io/ip/', code=401, text=fixture_text('sfp_fraudguard/error_401.json'))
            # Before the fix the 401 body was parsed as a result and strptime(None) crashed.
            self.assertEqual([], h.run('IP_ADDRESS', '1.221.157.205'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '1.221.157.206'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_netblock_stops_after_credentials_rejected(self):
        with self.harness() as h:
            h.route(r'api\.fraudguard\.io/ip/', code=401, text=fixture_text('sfp_fraudguard/error_401.json'))
            self.assertEqual([], h.run('NETBLOCK_OWNER', '1.221.157.0/24'))
            self.assertTrue(h.module.errorState)
            # Only the first address of the /24 is tried.
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_malformed_json_should_emit_nothing(self):
        with self.harness() as h:
            h.route(r'api\.fraudguard\.io/ip/', text='{"isocode": ')
            self.assertEqual([], h.run('IP_ADDRESS', '1.221.157.205'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_without_credentials_should_not_query(self):
        with self.harness(fraudguard_api_key_password='') as h:
            self.assertEqual([], h.run('IP_ADDRESS', '1.221.157.205'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
