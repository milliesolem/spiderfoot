# Fixtures (test/unit/modules/fixtures/sfp_ipregistry/), real replies captured 2026-11-29 with the
# public demo key "tryout" used throughout https://ipregistry.co/docs:
#   ip_8.8.8.8.json           https://api.ipregistry.co/8.8.8.8 (country flag URLs dropped)
#   ip_8.8.8.8_flagged.json   the same reply with security.is_abuser and is_threat set to true by hand
#   invalid_api_key.json      HTTP 403 body for ?key=invalid
#   reserved_ip_address.json  HTTP 400 body for https://api.ipregistry.co/10.0.0.1
import json
import unittest

from modules.sfp_ipregistry import sfp_ipregistry
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

API = r'^https://api\.ipregistry\.co/'


class TestModuleIpRegistry(unittest.TestCase):

    def test_opts(self):
        module = sfp_ipregistry()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_ipregistry()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_ipregistry()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_ipregistry()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_ipregistry()
        module.setup(sf, dict())

        target_value = "example target value"
        target_type = "IP_ADDRESS"
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = "ROOT"
        event_data = "example data"
        event_module = ""
        source_event = ""
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def harness(self):
        return ModuleHarness(sfp_ipregistry, self.default_options,
                             opts={**self.default_options, 'api_key': 'k'},
                             target_value='8.8.8.8', target_type='IP_ADDRESS')

    def test_handleEvent_ip_emits_location_coordinates_and_raw_data(self):
        with self.harness() as h:
            h.route(API + r'8\.8\.8\.8$', json=fixture_json('sfp_ipregistry/ip_8.8.8.8.json'))

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual([], h.unmatched)
            self.assertEqual({'Authorization': 'ApiKey k'}, h.requests[0]['headers'])
            self.assertEqual(['GEOINFO', 'PHYSICAL_COORDINATES', 'RAW_RIR_DATA'], [e.eventType for e in h.emitted()])
            self.assertEqual(['Mountain View, California, 94043, United States'], h.data('GEOINFO'))
            self.assertEqual(['37.40552, -122.07746'], h.data('PHYSICAL_COORDINATES'))
            self.assertEqual('8.8.8.0/24', json.loads(h.data('RAW_RIR_DATA')[0])['connection']['route'])

    def test_handleEvent_threat_flags_report_malicious_ip(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_ipregistry/ip_8.8.8.8_flagged.json'))
            h.run('IP_ADDRESS', '8.8.8.8')
            self.assertEqual(['ipregistry [8.8.8.8]'], h.data('MALICIOUS_IPADDR'))

    def test_handleEvent_invalid_key_sets_errorState_and_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_ipregistry/invalid_api_key.json'), code=403)

            h.run('IP_ADDRESS', '8.8.8.8')
            h.run('IP_ADDRESS', '1.1.1.1')

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_reserved_address_is_skipped_without_errorState(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_ipregistry/reserved_ip_address.json'), code=400)
            h.run('IP_ADDRESS', '10.0.0.1')
            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)

    def test_handleEvent_no_response_or_bad_json_emits_nothing(self):
        with self.harness() as h:
            h.route(API + r'1\.1\.1\.1$', text='<html>bad gateway</html>', code=502)
            h.run('IP_ADDRESS', '1.1.1.1')
            h.run('IP_ADDRESS', '1.0.0.1')  # unrouted: no response at all
            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)
