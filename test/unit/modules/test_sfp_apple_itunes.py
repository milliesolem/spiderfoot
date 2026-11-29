# Fixtures:
#   fixtures/sfp_apple_itunes/search_com_google.json: real response from
#   https://itunes.apple.com/search?media=software&entity=software,iPadSoftware,softwareDeveloper&limit=100&term=com.google
#   captured 2026-11-29, trimmed to five results and the fields the module reads.
import json
import unittest
from unittest import mock


from modules.sfp_apple_itunes import sfp_apple_itunes
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json


class TestModuleAppleItunes(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch('modules.sfp_apple_itunes.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_opts(self):
        module = sfp_apple_itunes()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_apple_itunes()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_apple_itunes()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_apple_itunes()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self):
        # Scans hand every module the global '_' options; do the same here.
        return ModuleHarness(sfp_apple_itunes, self.default_options, opts=dict(self.default_options),
                             target_value='google.com', target_type='INTERNET_NAME')

    def test_handleEvent_matching_bundles_emit_apps_hosts_and_links(self):
        with self.harness() as h:
            h.route(r'itunes\.apple\.com/search\?', json=fixture_json('sfp_apple_itunes/search_com_google.json'))
            h.run('DOMAIN_NAME', 'google.com')

            self.assertIn('term=com.google', h.urls()[0])
            self.assertIn('media=software', h.urls()[0])
            self.assertEqual([
                "Google 448.4 (com.google.GoogleMobile)\n<SFURL>https://apps.apple.com/us/app/google/id284815942?uo=4</SFURL>",
                "Google Analytics 4.14.6557 (com.google.AnalyticsApp)\n<SFURL>https://apps.apple.com/us/app/google-analytics/id881599038?uo=4</SFURL>",
                "Google Maps 26.47.1 (com.google.Maps)\n<SFURL>https://apps.apple.com/us/app/google-maps/id585027354?uo=4</SFURL>",
                "gFiber: The Google Fiber App 3.26.0 (com.google.myfiber)\n<SFURL>https://apps.apple.com/us/app/gfiber-the-google-fiber-app/id1063844759?uo=4</SFURL>",
            ], h.data('APPSTORE_ENTRY'))
            self.assertEqual(['http://maps.google.com/about', 'http://www.google.com/search/about'],
                             sorted(h.data('LINKED_URL_INTERNAL')))
            self.assertEqual(['maps.google.com', 'www.google.com'], sorted(h.data('INTERNET_NAME')))
            self.assertEqual(['gfiber.com'], h.data('AFFILIATE_INTERNET_NAME'))

            raw = h.data('RAW_RIR_DATA')
            self.assertEqual(1, len(raw))
            bundles = [app['bundleId'] for app in json.loads(raw[0])]
            # The unrelated "Forms for Google Docs" hit is not reported
            self.assertEqual(['com.google.GoogleMobile', 'com.google.AnalyticsApp', 'com.google.Maps', 'com.google.myfiber'], bundles)

    def test_handleEvent_app_listed_under_two_entities_is_reported_once(self):
        data = fixture_json('sfp_apple_itunes/search_com_google.json')
        maps = [r for r in data['results'] if r['bundleId'] == 'com.google.Maps'][0]
        # The same app returned again for the iPadSoftware entity
        data['results'] = [maps, dict(maps, kind='software', wrapperType='software')]
        with self.harness() as h:
            h.route(r'itunes\.apple\.com/search\?', json=data)
            h.run('DOMAIN_NAME', 'google.com')
            self.assertEqual(1, len(h.data('APPSTORE_ENTRY')))
            self.assertEqual(['http://maps.google.com/about'], h.data('LINKED_URL_INTERNAL'))
            self.assertEqual(1, len(json.loads(h.data('RAW_RIR_DATA')[0])))

    def test_handleEvent_no_matching_bundle_emits_nothing(self):
        with self.harness() as h:
            data = fixture_json('sfp_apple_itunes/search_com_google.json')
            data['results'] = [r for r in data['results'] if r['bundleId'] == 'com.bd.formsapp']
            h.route(r'itunes\.apple\.com/search\?', json=data)
            self.assertEqual([], h.run('DOMAIN_NAME', 'google.com'))

    def test_handleEvent_http_error_emits_nothing(self):
        with self.harness() as h:
            h.route(r'itunes\.apple\.com/search\?', json={'errorMessage': 'Invalid value(s) for key(s): [resultEntity]'}, code=400)
            self.assertEqual([], h.run('DOMAIN_NAME', 'google.com'))

    def test_handleEvent_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(r'itunes\.apple\.com/search\?', text='{"resultCount": 1, "results": [')
            self.assertEqual([], h.run('DOMAIN_NAME', 'google.com'))

    def test_handleEvent_empty_results_emits_nothing(self):
        with self.harness() as h:
            h.route(r'itunes\.apple\.com/search\?', json={'resultCount': 0, 'results': []})
            self.assertEqual([], h.run('DOMAIN_NAME', 'google.com'))

    def test_handleEvent_same_domain_is_queried_once(self):
        with self.harness() as h:
            h.route(r'itunes\.apple\.com/search\?', json={'resultCount': 0, 'results': []})
            h.run('DOMAIN_NAME', 'google.com')
            h.run('DOMAIN_NAME', 'google.com')
            self.assertEqual(1, len(h.requests))
