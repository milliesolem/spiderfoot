# Fixtures (test/unit/modules/fixtures/sfp_ipapico/), real keyless replies captured 2026-11-29:
#   ip_8.8.8.8.json                 https://ipapi.co/8.8.8.8/json/
#   ip_2606_4700_4700__1111.json    https://ipapi.co/2606:4700:4700::1111/json/
#   reserved_10.0.0.1.json          https://ipapi.co/10.0.0.1/json/ (HTTP 200, "error": true)
#   rate_limited.json               HTTP 429 body the free tier sends after a burst of requests
#   invalid_key.json                HTTP 403 body of https://ipapi.co/1.1.1.1/json/?key=invalid
import json
import unittest
from unittest import mock

from modules.sfp_ipapico import sfp_ipapico
from sflib import SpiderFoot
from spiderfoot.config import DEFAULT_USER_AGENT
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://ipapi\.co/'


class TestModuleIpapico(unittest.TestCase):

    def test_opts(self):
        module = sfp_ipapico()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_ipapico()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_ipapico()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_ipapico()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        patcher = mock.patch('modules.sfp_ipapico.time.sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self):
        return ModuleHarness(sfp_ipapico, self.default_options, opts=self.default_options,
                             target_value='8.8.8.8', target_type='IP_ADDRESS')

    def test_handleEvent_ip_emits_geoinfo_coordinates_and_raw_data(self):
        with self.harness() as h:
            h.route(API + r'8\.8\.8\.8/json/$', json=fixture_json('sfp_ipapico/ip_8.8.8.8.json'))

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['GEOINFO', 'PHYSICAL_COORDINATES', 'RAW_RIR_DATA'], [e.eventType for e in h.emitted()])
            self.assertEqual(['Mountain View, California, CA, United States, US'], h.data('GEOINFO'))
            self.assertEqual(['37.42301, -122.083352'], h.data('PHYSICAL_COORDINATES'))
            self.assertEqual('AS15169', json.loads(h.data('RAW_RIR_DATA')[0])['asn'])

    def test_handleEvent_ipv6(self):
        with self.harness() as h:
            h.route(API + r'2606:4700:4700::1111/json/$', json=fixture_json('sfp_ipapico/ip_2606_4700_4700__1111.json'))

            h.run('IPV6_ADDRESS', '2606:4700:4700::1111')

            self.assertEqual(['San Francisco, California, CA, United States, US'], h.data('GEOINFO'))
            self.assertEqual(['37.77493, -122.41942'], h.data('PHYSICAL_COORDINATES'))

    def test_handleEvent_reserved_address_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_ipapico/reserved_10.0.0.1.json'))
            h.run('IP_ADDRESS', '10.0.0.1')
            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rate_limit_waits_and_retries_once(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_ipapico/rate_limited.json'), code=429, times=1)
            h.route(API, json=fixture_json('sfp_ipapico/ip_8.8.8.8.json'))

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual(2, len(h.requests))
            self.sleep.assert_any_call(1.0)
            self.assertEqual(1, len(h.data('GEOINFO')))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_persistent_rate_limit_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_ipapico/rate_limited.json'), code=429)

            h.run('IP_ADDRESS', '8.8.8.8')
            h.run('IP_ADDRESS', '1.1.1.1')

            self.assertEqual(2, len(h.requests))
            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)

    def test_handleEvent_forbidden_sets_errorState(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_ipapico/invalid_key.json'), code=403)
            h.run('IP_ADDRESS', '8.8.8.8')
            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)

    def test_handleEvent_sends_a_non_browser_user_agent(self):
        # Cloudflare in front of ipapi.co answers browser user agents, such as
        # SpiderFoot's default Firefox _useragent, with a 403 challenge page.
        with ModuleHarness(sfp_ipapico, self.default_options, opts={**self.default_options, '_useragent': DEFAULT_USER_AGENT},
                           target_value='8.8.8.8', target_type='IP_ADDRESS') as h:
            h.route(API, json=fixture_json('sfp_ipapico/ip_8.8.8.8.json'))
            h.run('IP_ADDRESS', '8.8.8.8')
            self.assertEqual(['SpiderFoot'], [r['useragent'] for r in h.requests])
            self.assertEqual(1, len(h.data('GEOINFO')))

    def test_handleEvent_cloudflare_challenge_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text='<!DOCTYPE html><html><head><title>Just a moment...</title></head></html>', code=403)
            h.run('IP_ADDRESS', '8.8.8.8')
            h.run('IP_ADDRESS', '1.1.1.1')
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)

    def test_retryWait_is_clamped(self):
        self.assertEqual(1.0, sfp_ipapico.retryWait(fixture_text('sfp_ipapico/rate_limited.json')))
        self.assertEqual(10.0, sfp_ipapico.retryWait('{"wait": 3600}'))
        self.assertEqual(1.0, sfp_ipapico.retryWait('{"wait": 0.1}'))
        self.assertEqual(1.0, sfp_ipapico.retryWait('{"wait": NaN}'))
        self.assertEqual(1.0, sfp_ipapico.retryWait('{"wait": "soon"}'))
        self.assertEqual(1.0, sfp_ipapico.retryWait('[]'))
        self.assertEqual(1.0, sfp_ipapico.retryWait(None))

    def test_handleEvent_malformed_or_missing_body_emits_nothing(self):
        with self.harness() as h:
            h.route(API + r'8\.8\.8\.8', text='<html>oops</html>')
            h.run('IP_ADDRESS', '8.8.8.8')
            h.run('IP_ADDRESS', '1.1.1.1')  # unrouted: no response at all
            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)
