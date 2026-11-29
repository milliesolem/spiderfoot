# Fixtures (sfp_focsec/):
#   ip_docs_example.json - example response of GET /v1/ip/<ip>, https://docs.focsec.com/#ip
#                          (fetched 2026-11-29).
#   error_401.json       - real reply of https://api.focsec.com/v1/ip/8.8.8.8 with an invalid
#                          Authorization header, captured 2026-11-29.
import json

import unittest

from modules.sfp_focsec import sfp_focsec
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text


class TestModuleFocsec(unittest.TestCase):

    def test_opts(self):
        module = sfp_focsec()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_focsec()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_focsec()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_focsec()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_focsec()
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
        return ModuleHarness(sfp_focsec, self.default_options,
                             opts={**self.default_options, 'api_key': 'k3y', **opts},
                             target_value='82.40.11.200', target_type='IP_ADDRESS')

    def test_handleEvent_proxy_ip_should_emit_proxy_host_and_geoinfo(self):
        with self.harness() as h:
            h.route(r'^https://api\.focsec\.com/v1/ip/82\.40\.11\.200$', json=fixture_json('sfp_focsec/ip_docs_example.json'))
            h.run('IP_ADDRESS', '82.40.11.200')

            self.assertEqual(['82.40.11.200'], h.data('PROXY_HOST'))
            self.assertEqual(['Berlin, Germany'], h.data('GEOINFO'))
            self.assertEqual({'RAW_RIR_DATA', 'PROXY_HOST', 'GEOINFO'}, h.types())
            self.assertEqual(fixture_json('sfp_focsec/ip_docs_example.json'), json.loads(h.data('RAW_RIR_DATA')[0]))
            # The key travels in the Authorization header, not in the URL.
            self.assertEqual('k3y', h.requests[0]['headers']['Authorization'])
            self.assertNotIn('k3y', h.urls()[0])

    def test_handleEvent_bot_tor_vpn_flags_should_emit_each_type(self):
        data = dict(fixture_json('sfp_focsec/ip_docs_example.json'), is_bot=True, is_tor=True, is_vpn=True, is_proxy=False)
        with self.harness() as h:
            h.route(r'api\.focsec\.com/v1/ip/', json=data)
            h.run('IPV6_ADDRESS', '2001:db8::5')
            self.assertEqual(['Focsec [2001:db8::5]'], h.data('MALICIOUS_IPADDR'))
            self.assertEqual(['2001:db8::5'], h.data('TOR_EXIT_NODE'))
            self.assertEqual(['2001:db8::5'], h.data('VPN_HOST'))
            self.assertEqual([], h.data('PROXY_HOST'))

    def test_handleEvent_not_found_should_emit_nothing(self):
        with self.harness() as h:
            h.route(r'api\.focsec\.com/v1/ip/', code=404, json={'error': 'Not found'})
            self.assertEqual([], h.run('IP_ADDRESS', '82.40.11.200'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_should_emit_nothing(self):
        with self.harness() as h:
            h.route(r'api\.focsec\.com/v1/ip/', text='{"ip": "82.40')
            self.assertEqual([], h.run('IP_ADDRESS', '82.40.11.200'))

    def test_handleEvent_invalid_key_should_set_errorState(self):
        with self.harness() as h:
            h.route(r'api\.focsec\.com/v1/ip/', code=401, text=fixture_text('sfp_focsec/error_401.json'))
            self.assertEqual([], h.run('IP_ADDRESS', '82.40.11.200'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '82.40.11.201'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_payment_required_should_set_errorState(self):
        with self.harness() as h:
            h.route(r'api\.focsec\.com/v1/ip/', code=402, json={'error': 'Subscription expired'})
            self.assertEqual([], h.run('IP_ADDRESS', '82.40.11.200'))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_daily_limit_should_set_errorState(self):
        # https://docs.focsec.com/#errors: 429 "Daily request limit exceeded"
        with self.harness() as h:
            h.route(r'api\.focsec\.com/v1/ip/', code=429, json={'error': 'Daily request limit exceeded'})
            self.assertEqual([], h.run('IP_ADDRESS', '82.40.11.200'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '82.40.11.201'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_bad_request_is_not_fatal(self):
        with self.harness() as h:
            h.route(r'api\.focsec\.com/v1/ip/2001', code=400, json={'error': 'Invalid IP address'})
            h.route(r'api\.focsec\.com/v1/ip/82\.40\.11\.200$', json=fixture_json('sfp_focsec/ip_docs_example.json'))
            self.assertEqual([], h.run('IPV6_ADDRESS', '2001:db8::5'))
            self.assertFalse(h.module.errorState)
            h.run('IP_ADDRESS', '82.40.11.200')
            self.assertEqual(['82.40.11.200'], h.data('PROXY_HOST'))

    def test_handleEvent_without_api_key_should_not_query(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('IP_ADDRESS', '82.40.11.200'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
