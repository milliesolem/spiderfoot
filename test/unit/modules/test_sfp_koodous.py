# Fixtures (test/unit/modules/fixtures/sfp_koodous/), prepared 2026-11-29:
#   apks_page1.json / apks_page2.json  GET /apks/?search=... pages (DRF cursor pagination: next, previous,
#                                      results[]); the first result is the example response of
#                                      https://docs.koodous.com/api/apks.html, the others reuse its fields
#   error_invalid_token.json           real HTTP 401 body from developer.koodous.com/apks/ with a bad token
import unittest
from unittest import mock

from modules.sfp_koodous import sfp_koodous
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://developer\.koodous\.com/apks/\?'


class TestModuleKoodous(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch('modules.sfp_koodous.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_koodous, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', **opts},
                             target_value='samsung.com', target_type='INTERNET_NAME')

    def test_opts(self):
        module = sfp_koodous()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_koodous()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_koodous()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_koodous()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "404"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_koodous()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["401", "402", "403", "429", "500", "502", "503"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_koodous()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_koodous()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'EMAILADDR'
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

    def test_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'samsung.com'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_matching_apps_across_pages(self):
        with self.harness() as h:
            h.route(API + r'search=package%3Acom\.samsung$', json=fixture_json('sfp_koodous/apks_page1.json'))
            h.route(API + r'search=package%3Acom\.samsung&cursor=cD0yMDIyLTAxLTE0KzA4JTNBNDElM0EwMS42NDg3Mjg%3D$',
                    json=fixture_json('sfp_koodous/apks_page2.json'))
            h.run('DOMAIN_NAME', 'samsung.com')

            self.assertEqual('Token k', h.requests[0]['headers']['Authorization'])
            self.assertEqual(2, len(h.requests))
            self.assertEqual(['APPSTORE_ENTRY', 'RAW_RIR_DATA', 'APPSTORE_ENTRY', 'RAW_RIR_DATA'], [e.eventType for e in h.events])
            # com.samsungfans.* is not a samsung.com package; the result without an app name is skipped.
            self.assertEqual([
                "Sticker Center 2.2.00.16 (com.samsung.android.stickercenter)\n"
                "<SFURL>https://koodous.com/apks/ca9139a9978f306d07da26d6b299661af67f99e6b1e2f1c19f29b11fb44eb429</SFURL>",
                "Samsung Notes (com.samsung.android.app.notes)\n"
                "<SFURL>https://koodous.com/apks/3333333333333333333333333333333333333333333333333333333333333333</SFURL>",
            ], h.data('APPSTORE_ENTRY'))
            self.assertEqual([], h.unmatched)

    def test_max_pages_stops_paging(self):
        with self.harness(max_pages=1) as h:
            h.route(API, json=fixture_json('sfp_koodous/apks_page1.json'))
            h.run('DOMAIN_NAME', 'samsung.com')
            self.assertEqual(1, len(h.requests))

    def test_no_matching_apps_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json={'next': None, 'previous': None, 'results': []})
            self.assertEqual([], h.run('DOMAIN_NAME', 'samsung.com'))
            self.assertFalse(h.module.errorState)

    def test_not_found_is_not_fatal(self):
        with self.harness() as h:
            h.route(API, json={'detail': 'Not found.'}, code=404)
            self.assertEqual([], h.run('DOMAIN_NAME', 'samsung.com'))
            self.assertFalse(h.module.errorState)
            h.run('DOMAIN_NAME', 'samsung.de')
            self.assertEqual(2, len(h.requests))

    def test_invalid_token_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_koodous/error_invalid_token.json'), code=401)
            self.assertEqual([], h.run('DOMAIN_NAME', 'samsung.com'))
            self.assertTrue(h.module.errorState)

    def test_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text='<html></html>')
            self.assertEqual([], h.run('DOMAIN_NAME', 'samsung.com'))
