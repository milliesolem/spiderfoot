# Fixtures (test/unit/modules/fixtures/sfp_wigle/):
#   No key was available and the WiGLE swagger publishes no example body, so the JSON fixtures follow the
#   NetSearchResponse / WiFiNetwork schema of https://api.wigle.net/swagger.json (read 2026-11-29) with
#   placeholder networks: made-up SSIDs and BSSIDs from the RFC 7042 documentation range 00:00:5E:00:53:xx.
#   network_search.json        three results, one of them with a hidden (null) SSID
#   network_search_empty.json  no results
#   too_many_queries.json      a failed search mentioning the daily limit
#   not_authorized.txt         the HTTP 401 body of /api/v2/network/search without valid credentials
#                              (probed 2026-11-29)
import base64
import datetime
import unittest
import urllib.parse

from modules.sfp_wigle import sfp_wigle
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

KEY = base64.b64encode(b'AID0123456789abcdef:0123456789abcdef0123456789abcdef').decode()
API = r'^https://api\.wigle\.net/api/v2/network/search\?'
COORDS = '51.5007, -0.1246'


class TestModuleWigle(unittest.TestCase):

    def test_opts(self):
        module = sfp_wigle()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_wigle()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_wigle()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_wigle()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_wigle()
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

    def harness(self, **opts):
        return ModuleHarness(sfp_wigle, self.default_options,
                             opts={**self.default_options, 'api_key_encoded': KEY, **opts})

    def query(self, h):
        return dict(urllib.parse.parse_qsl(urllib.parse.urlparse(h.urls()[0]).query))

    def test_handleEvent_reports_nearby_networks(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_wigle/network_search.json'))

            events = h.run('PHYSICAL_COORDINATES', COORDS)

            # The hidden network (null SSID) is left out
            self.assertEqual([
                'ExampleCafe-Guest (Net ID: 00:00:5E:00:53:01)',
                'Example Office 5G (Net ID: 00:00:5E:00:53:02)',
            ], [e.data for e in events])
            self.assertEqual({'WIFI_ACCESS_POINT'}, h.types())
            self.assertTrue(all(e.sourceEvent.eventType == 'PHYSICAL_COORDINATES' for e in events))

            req = h.requests[0]
            self.assertEqual('Basic ' + KEY, req['headers']['Authorization'])
            self.assertEqual('application/json', req['headers']['Accept'])

            q = self.query(h)
            # A box of +/- variance around the point, nearest networks first
            self.assertEqual('51.490700', q['latrange1'])
            self.assertEqual('51.510700', q['latrange2'])
            self.assertEqual('-0.134600', q['longrange1'])
            self.assertEqual('-0.114600', q['longrange2'])
            self.assertEqual('51.5007', q['closestLat'])
            self.assertEqual('-0.1246', q['closestLong'])
            expected = (datetime.datetime.now() - datetime.timedelta(days=365)).strftime('%Y%m%d')
            self.assertEqual(expected, q['lastupdt'])
            # Any value of onlymine (even "false") limits results to the caller's own networks
            for param in ('onlymine', 'freenet', 'paynet', 'variance'):
                self.assertNotIn(param, q)

    def test_handleEvent_variance_is_clamped_and_days_limit_can_be_disabled(self):
        with self.harness(variance='5', days_limit='0') as h:
            h.route(API, json=fixture_json('sfp_wigle/network_search_empty.json'))

            h.run('PHYSICAL_COORDINATES', '10,20')

            q = self.query(h)
            self.assertEqual(('9.800000', '10.200000'), (q['latrange1'], q['latrange2']))
            self.assertEqual(('19.800000', '20.200000'), (q['longrange1'], q['longrange2']))
            self.assertNotIn('lastupdt', q)

    def test_handleEvent_no_results_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_wigle/network_search_empty.json'))

            self.assertEqual([], h.run('PHYSICAL_COORDINATES', COORDS))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text='{"success":true,"results":[{"ssid":')

            self.assertEqual([], h.run('PHYSICAL_COORDINATES', COORDS))

    def test_handleEvent_unparsable_coordinates_make_no_request(self):
        with self.harness() as h:
            for coords in ['somewhere', '51.5', '91.0,10.0', '1,2,3']:
                self.assertEqual([], h.run('PHYSICAL_COORDINATES', coords))
            self.assertEqual([], h.requests)

    def test_handleEvent_rejected_key_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_wigle/not_authorized.txt'), code=401)

            h.run('PHYSICAL_COORDINATES', COORDS)
            h.run('PHYSICAL_COORDINATES', '10,20')

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_daily_limit_sets_errorState(self):
        for code in (429, 200):
            with self.subTest(code=code), self.harness() as h:
                h.route(API, json=fixture_json('sfp_wigle/too_many_queries.json'), code=code)

                self.assertEqual([], h.run('PHYSICAL_COORDINATES', COORDS))
                self.assertTrue(h.module.errorState)

    def test_handleEvent_ssid_naming_the_limit_is_not_a_limit(self):
        # SSIDs are chosen by whoever runs the access point
        body = fixture_json('sfp_wigle/network_search.json')
        body['results'][0]['ssid'] = 'too many queries today.'
        with self.harness() as h:
            h.route(API, json=body)

            h.run('PHYSICAL_COORDINATES', COORDS)

            self.assertEqual(['too many queries today. (Net ID: 00:00:5E:00:53:01)',
                              'Example Office 5G (Net ID: 00:00:5E:00:53:02)'], h.data('WIFI_ACCESS_POINT'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_other_failed_search_does_not_stop_the_module(self):
        with self.harness() as h:
            h.route(API, json={'success': False, 'message': 'Query Failed'}, times=1)
            h.route(API, json=fixture_json('sfp_wigle/network_search.json'))

            self.assertEqual([], h.run('PHYSICAL_COORDINATES', COORDS))
            self.assertFalse(h.module.errorState)
            self.assertEqual(2, len(h.run('PHYSICAL_COORDINATES', '10,20')))

    def test_handleEvent_invalid_days_limit_searches_without_age_filter(self):
        with self.harness(days_limit='a year') as h:
            h.route(API, json=fixture_json('sfp_wigle/network_search_empty.json'))

            h.run('PHYSICAL_COORDINATES', COORDS)

            self.assertEqual(1, len(h.requests))
            self.assertNotIn('lastupdt', self.query(h))

    def test_handleEvent_invalid_key_makes_no_request(self):
        for key in ['', 'not base64!']:
            with self.subTest(key=key), self.harness(api_key_encoded=key) as h:
                self.assertEqual([], h.run('PHYSICAL_COORDINATES', COORDS))
                self.assertEqual([], h.requests)
                self.assertTrue(h.module.errorState)
