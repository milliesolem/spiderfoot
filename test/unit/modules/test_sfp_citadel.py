# Fixtures (test/unit/modules/fixtures/sfp_citadel/):
#   search_public.json      "Public Response" example of https://leak-lookup.com/docs/search, 2026-11-29
#   search_private.json     "Private Response" example of the same page (two breaches kept)
#   error_invalid_key.json  real reply of POST https://leak-lookup.com/api/search with an invalid key, 2026-11-29
import unittest

import urllib.parse
from unittest import mock

from modules.sfp_citadel import sfp_citadel
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

SEARCH = r'^https://leak-lookup\.com/api/search$'


class TestModulecitadel(unittest.TestCase):

    def test_opts(self):
        module = sfp_citadel()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_citadel()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_citadel()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_citadel()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        patcher = mock.patch('modules.sfp_citadel.time.sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_citadel, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_breached_email_emits_one_event_per_breach(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_citadel/search_public.json'), method='POST')

            events = h.run('EMAILADDR', 'admin@spiderfoot.net')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['admin@spiderfoot.net [breach_sitename_1]', 'admin@spiderfoot.net [breach_sitename_2]',
                              'admin@spiderfoot.net [breach_sitename_3]', 'admin@spiderfoot.net [breach_sitename_4]'],
                             h.data('EMAILADDR_COMPROMISED'))
            self.assertEqual({'EMAILADDR_COMPROMISED'}, h.types())
            for e in events:
                self.assertEqual('admin@spiderfoot.net', e.sourceEvent.data)
            self.assertEqual({'query': ['admin@spiderfoot.net'], 'type': ['email_address'], 'key': ['k']},
                             urllib.parse.parse_qs(h.requests[0]['postData']))

    def test_handleEvent_private_response_reports_breach_names_only(self):
        with self.harness() as h:
            h.route(SEARCH, json=fixture_json('sfp_citadel/search_private.json'))

            h.run('EMAILADDR', 'admin@spiderfoot.net')

            self.assertEqual(['admin@spiderfoot.net [breach_sitename_1]', 'admin@spiderfoot.net [breach_sitename_2]'],
                             h.data('EMAILADDR_COMPROMISED'))

    def test_handleEvent_no_breaches_emits_nothing(self):
        for body in [{'error': 'false', 'message': {}}, {'error': 'false', 'message': []}, ['x'], 'not json']:
            with self.subTest(body=body), self.harness() as h:
                if isinstance(body, str):
                    h.route(SEARCH, text=body)
                else:
                    h.route(SEARCH, json=body)
                self.assertEqual([], h.run('EMAILADDR', 'nobody@spiderfoot.net'))
                self.assertFalse(h.module.errorState)

    def test_handleEvent_invalid_key_sets_errorState(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_citadel/error_invalid_key.json'))

            self.assertEqual([], h.run('EMAILADDR', 'admin@spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            h.run('EMAILADDR', 'other@spiderfoot.net')
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_daily_limit_sets_errorState(self):
        with self.harness() as h:
            h.route(SEARCH, json={'error': 'true', 'message': 'REQUEST LIMIT REACHED'})
            h.run('EMAILADDR', 'admin@spiderfoot.net')
            self.assertTrue(h.module.errorState)

    def test_handleEvent_blacklisted_query_is_not_fatal(self):
        with self.harness() as h:
            h.route(SEARCH, json={'error': 'true', 'message': 'SEARCH QUERY BLACKLISTED'})
            self.assertEqual([], h.run('EMAILADDR', 'admin@spiderfoot.net'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rate_limit_waits_and_retries_once(self):
        with self.harness() as h:
            h.route(SEARCH, json={'error': 'true', 'message': 'RATE LIMIT REACHED'}, times=1)
            h.route(SEARCH, text=fixture_text('sfp_citadel/search_public.json'))

            h.run('EMAILADDR', 'admin@spiderfoot.net')

            self.assertEqual(2, len(h.requests))
            self.sleep.assert_called_once_with(60)
            self.assertEqual(4, len(h.data('EMAILADDR_COMPROMISED')))

    def test_handleEvent_persistent_rate_limit_gives_up(self):
        with self.harness() as h:
            h.route(SEARCH, text='Too Many Requests', code=429)

            self.assertEqual([], h.run('EMAILADDR', 'admin@spiderfoot.net'))
            self.assertEqual(2, len(h.requests))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('EMAILADDR', 'admin@spiderfoot.net'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)
