# Fixtures (test/unit/modules/fixtures/sfp_ipstack/):
#   standard_134.201.250.155.json  the Standard Lookup example of the official docs
#                                  (https://docs.apilayer.com/ipstack/docs/getting-started, read 2026-11-29)
#   monthly_limit_reached.json     the usage-limit error example from the same page
#   invalid_access_key.json        real HTTP 401 body of https://api.ipstack.com/8.8.8.8?access_key=invalid,
#                                  captured 2026-11-29
#   unknown_address.json           hand-built: the all-null location shape returned for an address
#                                  ipstack cannot place
import unittest

from modules.sfp_ipstack import sfp_ipstack
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

API = r'^https://api\.ipstack\.com/'


class TestModuleIpstack(unittest.TestCase):

    def test_opts(self):
        module = sfp_ipstack()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_ipstack()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_ipstack()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_ipstack()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_ipstack()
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

    def harness(self):
        return ModuleHarness(sfp_ipstack, self.default_options,
                             opts={**self.default_options, 'api_key': 'k'},
                             target_value='134.201.250.155', target_type='IP_ADDRESS')

    def test_handleEvent_ip_emits_geoinfo_and_coordinates(self):
        with self.harness() as h:
            h.route(API + r'134\.201\.250\.155\?access_key=k$', json=fixture_json('sfp_ipstack/standard_134.201.250.155.json'))

            h.run('IP_ADDRESS', '134.201.250.155')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['GEOINFO', 'PHYSICAL_COORDINATES'], [e.eventType for e in h.emitted()])
            self.assertEqual(['Los Angeles, California, United States'], h.data('GEOINFO'))
            self.assertEqual(['34.0655, -118.2405'], h.data('PHYSICAL_COORDINATES'))

    def test_handleEvent_ipv6_is_looked_up(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_ipstack/standard_134.201.250.155.json'))
            h.run('IPV6_ADDRESS', '2001:db8::1')
            self.assertEqual(['https://api.ipstack.com/2001:db8::1?access_key=k'], h.urls())

    def test_handleEvent_invalid_key_sets_errorState_and_stops(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_ipstack/invalid_access_key.json'), code=401)

            h.run('IP_ADDRESS', '134.201.250.155')
            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_monthly_limit_sets_errorState(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_ipstack/monthly_limit_reached.json'))
            h.run('IP_ADDRESS', '134.201.250.155')
            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)

    def test_handleEvent_unknown_address_and_bad_bodies_emit_nothing(self):
        with self.harness() as h:
            h.route(API + r'192\.0\.2\.1\?', json=fixture_json('sfp_ipstack/unknown_address.json'))
            h.route(API + r'1\.1\.1\.1\?', text='not json')

            h.run('IP_ADDRESS', '192.0.2.1')
            h.run('IP_ADDRESS', '1.1.1.1')
            h.run('IP_ADDRESS', '1.0.0.1')  # unrouted: no response at all

            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)
