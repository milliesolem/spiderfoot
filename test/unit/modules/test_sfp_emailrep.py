# Fixtures (test/unit/modules/fixtures/sfp_emailrep/), taken 2026-11-29:
#   query_bill_microsoft.com.json        documented example reply (https://emailrep.io/ and
#                                        https://docs.sublime.security/reference/get_-email)
#   error_invalid_api_key.json           real HTTP 401 body of https://emailrep.io/<email> with a bad Key header
#   error_unauthenticated_disabled.json  real HTTP 429 body of the same URL without a key
import unittest
from unittest import mock

from modules.sfp_emailrep import sfp_emailrep
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

QUERY = r'^https://emailrep\.io/bill@microsoft\.com$'


class TestModuleEmailrep(unittest.TestCase):

    def test_opts(self):
        module = sfp_emailrep()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_emailrep()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_emailrep()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_emailrep()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        patcher = mock.patch('modules.sfp_emailrep.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_emailrep, self.default_options,
                             opts={**self.default_options, 'api_key': 'ek', **opts},
                             target_value='microsoft.com', target_type='INTERNET_NAME')

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_emailrep()
        module.setup(sf, dict())
        module.setTarget(SpiderFootTarget('microsoft.com', 'INTERNET_NAME'))

        evt = SpiderFootEvent('ROOT', 'bill@microsoft.com', '', '')
        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            h.run('EMAILADDR', 'bill@microsoft.com')

            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)

    def test_handleEvent_leaked_credentials_are_reported(self):
        with self.harness() as h:
            h.route(QUERY, json=fixture_json('sfp_emailrep/query_bill_microsoft.com.json'))

            h.run('EMAILADDR', 'bill@microsoft.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['bill@microsoft.com [Unknown]'], h.data('EMAILADDR_COMPROMISED'))
            self.assertEqual([], h.data('MALICIOUS_EMAILADDR'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))
            self.assertIn("'reputation': 'high'", h.data('RAW_RIR_DATA')[0])
            self.assertEqual('ek', h.requests[0]['headers']['Key'])
            self.assertEqual('SpiderFoot', h.requests[0]['useragent'])
            for e in h.emitted():
                self.assertEqual('bill@microsoft.com', e.sourceEvent.data)

    def test_handleEvent_malicious_activity_is_reported(self):
        data = fixture_json('sfp_emailrep/query_bill_microsoft.com.json')
        data['details']['credentials_leaked'] = False
        data['details']['malicious_activity'] = True
        with self.harness() as h:
            h.route(QUERY, json=data)

            h.run('EMAILADDR', 'bill@microsoft.com')

            self.assertEqual(['EmailRep [bill@microsoft.com]'], h.data('MALICIOUS_EMAILADDR'))
            self.assertEqual([], h.data('EMAILADDR_COMPROMISED'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_handleEvent_clean_reputation_emits_nothing(self):
        data = fixture_json('sfp_emailrep/query_bill_microsoft.com.json')
        data['details']['credentials_leaked'] = False
        with self.harness() as h:
            h.route(QUERY, json=data)

            h.run('EMAILADDR', 'bill@microsoft.com')

            self.assertEqual([], h.emitted())

    def test_handleEvent_invalid_address_is_not_fatal(self):
        for code, body in [(400, ''), (404, ''), (200, '{"email": '), (200, '[]')]:
            with self.subTest(code=code, body=body):
                with self.harness() as h:
                    h.route(QUERY, text=body, code=code)

                    h.run('EMAILADDR', 'bill@microsoft.com')

                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)

    def test_handleEvent_bad_key_or_quota_sets_errorState(self):
        for code, fixture in [(401, 'error_invalid_api_key.json'), (429, 'error_unauthenticated_disabled.json')]:
            with self.subTest(code=code):
                with self.harness() as h:
                    h.route(r'^https://emailrep\.io/', text=fixture_text(f'sfp_emailrep/{fixture}'), code=code)

                    h.run('EMAILADDR', 'bill@microsoft.com')
                    h.run('EMAILADDR', 'steve@microsoft.com')

                    self.assertTrue(h.module.errorState)
                    self.assertEqual([], h.emitted())
                    self.assertEqual(1, len(h.requests))
