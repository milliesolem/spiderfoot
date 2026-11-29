# Fixtures (test/unit/modules/fixtures/sfp_ipinfo/), real replies captured 2026-11-29:
#   ip_8.8.8.8.json       https://ipinfo.io/8.8.8.8/json (legacy endpoint; same flat schema with a token,
#                         this capture was made without one, hence the "readme" key)
#   bogon_10.0.0.1.json   https://ipinfo.io/10.0.0.1/json
#   unknown_token.json    HTTP 403 body for "Authorization: Bearer invalidtoken"
import unittest

from modules.sfp_ipinfo import sfp_ipinfo
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

API = r'^https://ipinfo\.io/'


class TestModuleIpinfo(unittest.TestCase):

    def test_opts(self):
        module = sfp_ipinfo()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_ipinfo()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_ipinfo()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_ipinfo()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_ipinfo()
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
        return ModuleHarness(sfp_ipinfo, self.default_options,
                             opts={**self.default_options, 'api_key': 'tok'},
                             target_value='8.8.8.8', target_type='IP_ADDRESS')

    def test_handleEvent_ip_emits_geoinfo_and_coordinates(self):
        with self.harness() as h:
            h.route(API + r'8\.8\.8\.8/json$', json=fixture_json('sfp_ipinfo/ip_8.8.8.8.json'))

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual([], h.unmatched)
            self.assertEqual({'Authorization': 'Bearer tok'}, h.requests[0]['headers'])
            self.assertEqual(['GEOINFO', 'PHYSICAL_COORDINATES'], [e.eventType for e in h.emitted()])
            self.assertEqual(['Mountain View, California, US'], h.data('GEOINFO'))
            self.assertEqual(['37.4056, -122.0775'], h.data('PHYSICAL_COORDINATES'))

    def test_handleEvent_bogon_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_ipinfo/bogon_10.0.0.1.json'))
            h.run('IP_ADDRESS', '10.0.0.1')
            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rejected_token_sets_errorState_and_stops(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_ipinfo/unknown_token.json'), code=403)

            h.run('IP_ADDRESS', '8.8.8.8')
            h.run('IP_ADDRESS', '1.1.1.1')

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_rate_limit_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text='Too Many Requests', code=429)
            h.run('IP_ADDRESS', '8.8.8.8')
            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)

    def test_handleEvent_country_only_and_bad_bodies(self):
        with self.harness() as h:
            h.route(API + r'1\.1\.1\.1/', json={'ip': '1.1.1.1', 'country': 'AU', 'loc': 'n/a'})
            h.route(API + r'1\.0\.0\.1/', text='not json')
            h.route(API + r'9\.9\.9\.9/', text='{"error": "x"}', code=500)

            h.run('IP_ADDRESS', '1.1.1.1')
            h.run('IP_ADDRESS', '1.0.0.1')
            h.run('IP_ADDRESS', '9.9.9.9')

            self.assertEqual(['AU'], h.data('GEOINFO'))
            self.assertEqual([], h.data('PHYSICAL_COORDINATES'))
            self.assertFalse(h.module.errorState)
