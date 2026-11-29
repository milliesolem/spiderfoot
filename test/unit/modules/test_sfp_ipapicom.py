# Fixtures (test/unit/modules/fixtures/sfp_ipapicom/):
#   standard_161.185.160.93.json  the Standard Lookup example from the official docs
#                                 (https://docs.apilayer.com/ipapi/docs/getting-started, read 2026-11-29),
#                                 trimmed to the location and connection objects
#   invalid_access_key.json       real HTTP 401 body of https://api.ipapi.com/api/8.8.8.8?access_key=invalid,
#                                 captured 2026-11-29
#   usage_limit_reached.json      error 104 and invalid_ip_address.json error 106, in the documented
#                                 {"success": false, "error": {code, type, info}} shape (same docs page)
import json
import unittest
from unittest import mock

from modules.sfp_ipapicom import sfp_ipapicom
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

API = r'^https://api\.ipapi\.com/api/'


class TestModuleipapicom(unittest.TestCase):

    def test_opts(self):
        module = sfp_ipapicom()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_ipapicom()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_ipapicom()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_ipapicom()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_ipapicom()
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
        patcher = mock.patch('modules.sfp_ipapicom.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_ipapicom, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', **opts},
                             target_value='161.185.160.93', target_type='IP_ADDRESS')

    def test_handleEvent_ip_emits_geoinfo_coordinates_and_raw_data(self):
        with self.harness() as h:
            h.route(API + r'161\.185\.160\.93\?access_key=k$', json=fixture_json('sfp_ipapicom/standard_161.185.160.93.json'))

            h.run('IP_ADDRESS', '161.185.160.93')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['GEOINFO', 'PHYSICAL_COORDINATES', 'RAW_RIR_DATA'], [e.eventType for e in h.emitted()])
            self.assertEqual(['Bath Beach, New York, NY, United States, US'], h.data('GEOINFO'))
            self.assertEqual(['40.69459915161133, -73.99063873291016'], h.data('PHYSICAL_COORDINATES'))
            self.assertEqual(22252, json.loads(h.data('RAW_RIR_DATA')[0])['connection']['asn'])
            self.assertFalse(h.module.errorState)

    def test_handleEvent_ipv6_is_looked_up_over_https(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_ipapicom/standard_161.185.160.93.json'))
            h.run('IPV6_ADDRESS', '2001:db8::1')
            self.assertEqual(['https://api.ipapi.com/api/2001:db8::1?access_key=k'], h.urls())

    def test_handleEvent_invalid_key_sets_errorState_and_stops(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_ipapicom/invalid_access_key.json'), code=401)

            h.run('IP_ADDRESS', '161.185.160.93')
            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_usage_limit_sets_errorState(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_ipapicom/usage_limit_reached.json'))
            h.run('IP_ADDRESS', '161.185.160.93')
            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)

    def test_handleEvent_invalid_ip_is_skipped_without_errorState(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_ipapicom/invalid_ip_address.json'))
            h.run('IP_ADDRESS', '999.1.1.1')
            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rate_limit_and_bad_bodies(self):
        with self.harness() as h:
            h.route(API + r'1\.1\.1\.1', text='not json')
            h.route(API + r'1\.0\.0\.1', text='[]')
            h.route(API + r'9\.9\.9\.9', text='', code=429)

            h.run('IP_ADDRESS', '1.1.1.1')
            h.run('IP_ADDRESS', '1.0.0.1')
            self.assertFalse(h.module.errorState)
            h.run('IP_ADDRESS', '9.9.9.9')

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
