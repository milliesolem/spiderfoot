# Fixtures (test/unit/modules/fixtures/sfp_clearbit/), taken 2026-11-29:
#   combined_alex_clearbit.com.json  example Person and Company attribute objects of the Combined API in
#                                    https://dashboard.clearbit.com/docs (archived 2023-12-24; the dashboard
#                                    now requires a login), trimmed and joined as {"person":..,"company":..}
#   error_invalid_api_key.json       real HTTP 401 body of person-stream.clearbit.com with a bad key
#   error_queued.json                "queued" error type from the same documentation's error table
import base64
import unittest

from modules.sfp_clearbit import sfp_clearbit
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

COMBINED = r'^https://person-stream\.clearbit\.com/v2/combined/find\?email='


class TestModuleClearbit(unittest.TestCase):

    def test_opts(self):
        module = sfp_clearbit()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_clearbit()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_clearbit()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_clearbit()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "202", "404", "422", "429"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_clearbit()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["401", "402", "403", "500", "502", "503"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_clearbit()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_clearbit()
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

    def harness(self, target='clearbit.com', **opts):
        return ModuleHarness(sfp_clearbit, self.default_options,
                             opts={**self.default_options, 'api_key': 'sk_test', **opts},
                             target_value=target, target_type='INTERNET_NAME')

    def test_handleEvent_email_emits_person_and_company_details(self):
        with self.harness() as h:
            h.route(COMBINED + r'alex%40clearbit\.com$', json=fixture_json('sfp_clearbit/combined_alex_clearbit.com.json'))

            h.run('EMAILADDR', 'alex@clearbit.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['Possible full name: Alex MacCaw'], h.data('RAW_RIR_DATA'))
            self.assertEqual(['San Francisco, California, United States'], h.data('GEOINFO'))
            self.assertEqual(['90 Sheridan, San Francisco, 94103, California, United States'], h.data('PHYSICAL_ADDRESS'))
            self.assertEqual(['+1 866-241-4820', '+1 415-805-3400'], h.data('PHONE_NUMBER'))
            self.assertEqual(['legal@clearbit.com', 'success@clearbit.com'], h.data('EMAILADDR'))
            self.assertEqual(['privacy@clearbit.com', 'support@clearbit.com'], h.data('EMAILADDR_GENERIC'))
            self.assertEqual(['clearbit.co', 'clearbit.ca', 'salesmarketingstack.com'], h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual([], h.data('INTERNET_NAME'))
            for e in h.emitted():
                self.assertEqual('alex@clearbit.com', e.sourceEvent.data)

            token = base64.b64encode(b'sk_test:').decode()
            self.assertEqual(f'Basic {token}', h.requests[0]['headers']['Authorization'])
            # Streaming requests may be held open for up to a minute.
            self.assertGreaterEqual(h.requests[0]['timeout'], 60)

    def test_handleEvent_domain_alias_of_target_is_internet_name(self):
        with self.harness(target='clearbit.ca') as h:
            h.route(COMBINED, json=fixture_json('sfp_clearbit/combined_alex_clearbit.com.json'))

            h.run('EMAILADDR', 'alex@clearbit.com')

            self.assertEqual(['clearbit.ca'], h.data('INTERNET_NAME'))
            self.assertEqual(['clearbit.co', 'salesmarketingstack.com'], h.data('AFFILIATE_INTERNET_NAME'))

    def test_handleEvent_person_only_result(self):
        data = fixture_json('sfp_clearbit/combined_alex_clearbit.com.json')
        data['company'] = None
        with self.harness() as h:
            h.route(COMBINED, json=data)

            h.run('EMAILADDR', 'alex@clearbit.com')

            self.assertEqual({'RAW_RIR_DATA', 'GEOINFO'}, h.types())

    def test_handleEvent_not_found_or_queued_emits_nothing(self):
        for code, body in [(404, '{"error":{"type":"unknown_record","message":"Unknown email address"}}'),
                           (202, fixture_text('sfp_clearbit/error_queued.json')),
                           (422, '{"error":{"type":"email_invalid","message":"Invalid email address"}}'),
                           (200, '{"person": null, "company": null}'),
                           (200, '[]'),
                           (200, '{"person": '),
                           (200, '')]:
            with self.subTest(code=code, body=body):
                with self.harness() as h:
                    h.route(COMBINED, text=body, code=code)

                    h.run('EMAILADDR', 'alex@clearbit.com')

                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)

    def test_handleEvent_invalid_key_sets_errorState_and_stops(self):
        with self.harness() as h:
            h.route(COMBINED, text=fixture_text('sfp_clearbit/error_invalid_api_key.json'), code=401)

            h.run('EMAILADDR', 'alex@clearbit.com')
            h.run('EMAILADDR', 'harlow@clearbit.com')

            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.emitted())
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_quota_exceeded_sets_errorState(self):
        with self.harness() as h:
            h.route(COMBINED, text='{"error":{"type":"over_quota","message":"Quota exceeded"}}', code=402)

            h.run('EMAILADDR', 'alex@clearbit.com')
            h.run('EMAILADDR', 'harlow@clearbit.com')

            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            h.run('EMAILADDR', 'alex@clearbit.com')

            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)

    def test_handleEvent_skips_duplicate_email(self):
        with self.harness() as h:
            h.route(COMBINED, json=fixture_json('sfp_clearbit/combined_alex_clearbit.com.json'))

            h.run('EMAILADDR', 'alex@clearbit.com')
            h.run('EMAILADDR', 'alex@clearbit.com')

            self.assertEqual(1, len(h.requests))
