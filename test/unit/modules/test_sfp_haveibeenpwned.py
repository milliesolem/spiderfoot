# Fixtures (test/unit/modules/fixtures/sfp_haveibeenpwned/), taken 2026-11-29:
#   breachedaccount_multiple-breaches.json  real reply of /api/v3/breachedaccount/multiple-breaches@hibp-integration-tests.com
#                                           with HIBP's public test key 00000000000000000000000000000000
#   error_invalid_subscription_key.json     real HTTP 401 body of the same endpoint for a non-test address
#   error_rate_limited.json                 HTTP 429 example of https://haveibeenpwned.com/API/v3#RateLimiting
#   pasteaccount_sample.json                "Sample paste response" of https://haveibeenpwned.com/API/v3#PastesForAccount
#                                           (the paste API does not accept the test key)
import unittest
from unittest import mock

from modules.sfp_haveibeenpwned import sfp_haveibeenpwned
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://haveibeenpwned\.com/api/v3/'
BREACHES = API + r'breachedaccount/'
PASTES = API + r'pasteaccount/'
EMAIL = 'multiple-breaches@hibp-integration-tests.com'


class TestModuleHaveibeenpwned(unittest.TestCase):

    def test_opts(self):
        module = sfp_haveibeenpwned()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_haveibeenpwned()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_haveibeenpwned()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_haveibeenpwned()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_haveibeenpwned()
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

    def setUp(self):
        patcher = mock.patch('modules.sfp_haveibeenpwned.time.sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_haveibeenpwned, self.default_options,
                             opts={**self.default_options, 'api_key': '00000000000000000000000000000000', **opts},
                             target_value='hibp-integration-tests.com', target_type='INTERNET_NAME')

    def test_handleEvent_email_emits_breaches(self):
        with self.harness() as h:
            h.route(BREACHES + r'multiple-breaches%40hibp-integration-tests\.com$',
                    json=fixture_json('sfp_haveibeenpwned/breachedaccount_multiple-breaches.json'))
            h.route(PASTES, text='', code=404)

            h.run('EMAILADDR', EMAIL)

            self.assertEqual([], h.unmatched)
            self.assertEqual([f'{EMAIL} [Adobe]', f'{EMAIL} [Stratfor]', f'{EMAIL} [Gawker]'], h.data('EMAILADDR_COMPROMISED'))
            self.assertEqual({'EMAILADDR_COMPROMISED'}, h.types())
            for e in h.emitted():
                self.assertEqual(EMAIL, e.sourceEvent.data)

            req = h.requests[0]
            self.assertEqual('00000000000000000000000000000000', req['headers']['hibp-api-key'])
            self.assertEqual('application/json', req['headers']['Accept'])
            self.assertEqual('SpiderFoot', req['useragent'])
            self.assertEqual(['breachedaccount', 'pasteaccount'], [r['url'].split('/')[5] for r in h.requests])

    def test_handleEvent_phone_number_uses_breach_search_only(self):
        with self.harness() as h:
            h.route(BREACHES + r'%2B61412345678$', json=[{'Name': 'Facebook'}])

            h.run('PHONE_NUMBER', '+61412345678')

            self.assertEqual(['+61412345678 [Facebook]'], h.data('PHONE_NUMBER_COMPROMISED'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_pastes_containing_the_address_are_reported(self):
        with self.harness() as h:
            h.route(BREACHES, text='', code=404)
            h.route(PASTES, json=fixture_json('sfp_haveibeenpwned/pasteaccount_sample.json'))
            h.route(r'^https://pastebin\.com/8Q0BvKD8$', text=f'Mar  4 19:14:54 host sshd: user {EMAIL} logged in')
            h.route(r'^http://pastie\.org/p/7152479$', text='nothing to see here')

            h.run('EMAILADDR', EMAIL)

            self.assertEqual(['https://pastebin.com/8Q0BvKD8'], h.data('LEAKSITE_URL'))
            self.assertEqual(1, len(h.data('LEAKSITE_CONTENT')))
            self.assertEqual('https://pastebin.com/8Q0BvKD8', h.emitted('LEAKSITE_CONTENT')[0].sourceEvent.data)
            self.assertEqual(EMAIL, h.emitted('LEAKSITE_URL')[0].sourceEvent.data)

    def test_handleEvent_not_found_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text='', code=404)

            h.run('EMAILADDR', 'opt-out@hibp-integration-tests.com')

            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_malformed_replies_emit_nothing(self):
        for body in ['[{"Name": ', '{"Name": "Adobe"}', '[{"Title": "Adobe"}, "Adobe"]']:
            with self.subTest(body=body):
                with self.harness() as h:
                    h.route(BREACHES, text=body)
                    h.route(PASTES, text=body)

                    h.run('EMAILADDR', EMAIL)

                    self.assertEqual([], h.emitted())

    def test_handleEvent_invalid_key_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_haveibeenpwned/error_invalid_subscription_key.json'), code=401)

            h.run('EMAILADDR', 'someone@example.com')
            h.run('EMAILADDR', 'other@example.com')

            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.emitted())
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_rate_limit_honours_retry_after(self):
        with self.harness() as h:
            h.route(BREACHES, text=fixture_text('sfp_haveibeenpwned/error_rate_limited.json'), code=429,
                    headers={'retry-after': '7'}, times=1)
            h.route(BREACHES, json=fixture_json('sfp_haveibeenpwned/breachedaccount_multiple-breaches.json'))
            h.route(PASTES, text='', code=404)

            h.run('EMAILADDR', EMAIL)

            self.assertEqual(3, len(h.data('EMAILADDR_COMPROMISED')))
            self.assertIn(mock.call(7), self.sleep.call_args_list)
            self.assertFalse(h.module.errorState)

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            h.run('EMAILADDR', EMAIL)

            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
