# Fixtures (test/unit/modules/fixtures/sfp_numverify/), taken 2026-11-29:
#   validate_14158586273.json            "standard API result set" of https://docs.apilayer.com/numverify/docs/getting-started
#   validate_invalid_number.json         the same object as numverify returns it for a number that fails validation
#   error_invalid_access_key.json        real HTTP 401 body of https://apilayer.net/api/validate with a bad access_key
#   error_usage_limit_reached.json       error 104 of the documentation's error table
#   error_non_numeric_phone_number.json  error 211 of the documentation's error table
import unittest
from unittest import mock

from modules.sfp_numverify import sfp_numverify
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text

API = r'^https://apilayer\.net/api/validate\?'


class TestModuleNumverify(unittest.TestCase):

    def test_opts(self):
        module = sfp_numverify()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_numverify()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_numverify()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_numverify()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_numverify()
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
        patcher = mock.patch('modules.sfp_numverify.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_numverify, self.default_options,
                             opts={**self.default_options, 'api_key': 'nv', **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_phone_number_emits_location_and_carrier(self):
        with self.harness() as h:
            h.route(API + r'number=14158586273&format=0&access_key=nv$', text=fixture_text('sfp_numverify/validate_14158586273.json'))

            h.run('PHONE_NUMBER', '+1 (415) 858-6273')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['Novato, United States'], h.data('GEOINFO'))
            self.assertEqual(['AT&T Mobility LLC'], h.data('PROVIDER_TELCO'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))
            self.assertIn("'line_type': 'mobile'", h.data('RAW_RIR_DATA')[0])
            for e in h.emitted():
                self.assertEqual('+1 (415) 858-6273', e.sourceEvent.data)

    def test_handleEvent_invalid_number_emits_nothing(self):
        for code, body in [(200, fixture_text('sfp_numverify/validate_invalid_number.json')),
                           (200, fixture_text('sfp_numverify/error_non_numeric_phone_number.json')),
                           (200, '{"valid": '),
                           (None, None)]:
            with self.subTest(code=code, body=body):
                with self.harness() as h:
                    h.route(API, text=body, code=code)

                    h.run('PHONE_NUMBER', '+1 123')

                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)

    def test_handleEvent_account_errors_set_errorState(self):
        for code, fixture in [(401, 'error_invalid_access_key.json'), (200, 'error_usage_limit_reached.json')]:
            with self.subTest(fixture=fixture):
                with self.harness() as h:
                    h.route(API, text=fixture_text(f'sfp_numverify/{fixture}'), code=code)

                    h.run('PHONE_NUMBER', '+14158586273')
                    h.run('PHONE_NUMBER', '+14158586274')

                    self.assertTrue(h.module.errorState)
                    self.assertEqual([], h.emitted())
                    self.assertEqual(1, len(h.requests))

    def test_handleEvent_https_restricted_plan_falls_back_to_http(self):
        restricted = '{"success": false, "error": {"code": 105, "type": "https_access_restricted", ' \
                     '"info": "Access Restricted - Your current Subscription Plan does not support HTTPS Encryption."}}'
        with self.harness() as h:
            h.route(API, text=restricted)
            h.route(r'^http://apilayer\.net/api/validate\?', text=fixture_text('sfp_numverify/validate_14158586273.json'))

            h.run('PHONE_NUMBER', '+14158586273')
            h.run('PHONE_NUMBER', '+14158586274')

            self.assertEqual(['https', 'http', 'http'], [u.split(':')[0] for u in h.urls()])
            self.assertEqual(['AT&T Mobility LLC', 'AT&T Mobility LLC'], h.data('PROVIDER_TELCO'))

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            h.run('PHONE_NUMBER', '+14158586273')

            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
