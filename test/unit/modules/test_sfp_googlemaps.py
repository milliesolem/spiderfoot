# Fixtures (Google Geocoding API v3, https://maps.googleapis.com/maps/api/geocode/json):
#   fixtures/sfp_googlemaps/geocode_ok.json: the sample JSON response of the official request/response guide
#       (https://developers.google.com/maps/documentation/geocoding/guides-v3/requests-geocoding), trimmed of a few
#       address components. Copied 2026-11-29; no key was available to capture a live answer.
#   fixtures/sfp_googlemaps/request_denied.json: real unauthenticated response to a request with an invalid key,
#       captured 2026-11-29 (HTTP 200, status REQUEST_DENIED).
#   fixtures/sfp_googlemaps/zero_results.json, over_query_limit.json: the status values documented under
#       "Status codes" in the same guide, written 2026-11-29.
import json
import unittest

from modules.sfp_googlemaps import sfp_googlemaps
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

GEOCODE = r'maps\.googleapis\.com/maps/api/geocode/json\?'
ADDRESS = '1600 Amphitheatre Parkway, Mountain View, CA'


class TestModuleGoogleMaps(unittest.TestCase):

    def test_opts(self):
        module = sfp_googlemaps()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_googlemaps()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_googlemaps()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_googlemaps()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_googlemaps()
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
        return ModuleHarness(sfp_googlemaps, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', **opts},
                             target_value='google.com', target_type='INTERNET_NAME')

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('PHYSICAL_ADDRESS', ADDRESS))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_handleEvent_geocodes_address(self):
        with self.harness() as h:
            h.route(GEOCODE, text=fixture_text('sfp_googlemaps/geocode_ok.json'))
            events = h.run('PHYSICAL_ADDRESS', ADDRESS)

            self.assertEqual(['RAW_RIR_DATA', 'PHYSICAL_COORDINATES', 'PHYSICAL_ADDRESS'],
                             [e.eventType for e in events])
            self.assertEqual(['37.4222804,-122.0843428'], h.data('PHYSICAL_COORDINATES'))
            self.assertEqual(['1600 Amphitheatre Pkwy, Mountain View, CA 94043, USA'], h.data('PHYSICAL_ADDRESS'))
            self.assertEqual(fixture_json('sfp_googlemaps/geocode_ok.json')['status'],
                             json.loads(h.data('RAW_RIR_DATA')[0])['status'])
            self.assertIn('key=k', h.urls()[0])
            self.assertIn('address=1600+Amphitheatre+Parkway%2C+Mountain+View%2C+CA', h.urls()[0])
            self.assertFalse(h.module.errorState)

    def test_handleEvent_keeps_zero_coordinates_and_skips_echoed_address(self):
        answer = fixture_json('sfp_googlemaps/geocode_ok.json')
        answer['results'][0]['geometry']['location'] = {'lat': 0.0, 'lng': 9.5}
        answer['results'][0]['formatted_address'] = ADDRESS
        with self.harness() as h:
            h.route(GEOCODE, json=answer)
            h.run('PHYSICAL_ADDRESS', ADDRESS)
            self.assertEqual(['0.0,9.5'], h.data('PHYSICAL_COORDINATES'))
            self.assertEqual([], h.data('PHYSICAL_ADDRESS'))

    def test_handleEvent_sends_non_ascii_address_as_utf8(self):
        with self.harness() as h:
            h.route(GEOCODE, text=fixture_text('sfp_googlemaps/zero_results.json'))
            h.run('PHYSICAL_ADDRESS', 'Büyük Hendek Caddesi, Beyoğlu, İstanbul')
            self.assertIn('address=B%C3%BCy%C3%BCk+Hendek+Caddesi%2C+Beyo%C4%9Flu%2C+%C4%B0stanbul', h.urls()[0])

    def test_handleEvent_ignores_its_own_addresses(self):
        with self.harness() as h:
            h.route(GEOCODE, text=fixture_text('sfp_googlemaps/geocode_ok.json'))
            evt = SpiderFootEvent('PHYSICAL_ADDRESS', '1600 Amphitheatre Pkwy, Mountain View, CA 94043, USA',
                                  'sfp_googlemaps', h.root)
            h.module.handleEvent(evt)
            self.assertEqual([], h.requests)
            self.assertEqual([], h.emitted())

    def test_handleEvent_zero_results_emits_nothing(self):
        with self.harness() as h:
            h.route(GEOCODE, text=fixture_text('sfp_googlemaps/zero_results.json'))
            self.assertEqual([], h.run('PHYSICAL_ADDRESS', 'Nowhere Street 99999, Atlantis'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_request_denied_sets_errorState(self):
        with self.harness() as h:
            h.route(GEOCODE, text=fixture_text('sfp_googlemaps/request_denied.json'))
            self.assertEqual([], h.run('PHYSICAL_ADDRESS', ADDRESS))
            self.assertTrue(h.module.errorState)

            # No further requests once the key has been rejected
            h.run('PHYSICAL_ADDRESS', 'Another Street 1, Springfield')
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_rate_limited_emits_nothing(self):
        with self.harness() as h:
            h.route(GEOCODE, text=fixture_text('sfp_googlemaps/over_query_limit.json'))
            self.assertEqual([], h.run('PHYSICAL_ADDRESS', ADDRESS))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_or_failed_response_emits_nothing(self):
        with self.harness() as h:
            h.route(GEOCODE, text='<html>oops</html>', times=1)
            h.route(GEOCODE, text='', code=500, times=1)
            self.assertEqual([], h.run('PHYSICAL_ADDRESS', ADDRESS))
            self.assertEqual([], h.run('PHYSICAL_ADDRESS', 'Another Street 1, Springfield'))
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_skips_duplicate_address(self):
        with self.harness() as h:
            h.route(GEOCODE, text=fixture_text('sfp_googlemaps/geocode_ok.json'))
            h.run('PHYSICAL_ADDRESS', ADDRESS)
            self.assertEqual([], h.run('PHYSICAL_ADDRESS', ADDRESS))
            self.assertEqual(1, len(h.requests))
