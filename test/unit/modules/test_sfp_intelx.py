# Fixtures (test/unit/modules/fixtures/sfp_intelx/), prepared 2026-11-29 without a key: the reply shapes of
# POST /intelligent/search, GET /intelligent/search/result, POST /phonebook/search and
# GET /phonebook/search/result as documented by the official SDK (IntelligenceX/SDK, Python/intelx/intelxapi.py:
# search id + status, records[] with systemid/added/name/bucket/keyvalues, selectors[] with selectortype 1-3).
# Values are illustrative. The real API answers a bad key with an empty HTTP 401 on all of 2./free./public.intelx.io.
import unittest
from datetime import datetime, timezone
from unittest import mock

from modules.sfp_intelx import sfp_intelx
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

BASE = r'^https://free\.intelx\.io/'
TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', '// ===END ICANN DOMAINS===']
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc).timestamp()


class TestModuleIntelx(unittest.TestCase):

    def setUp(self):
        for target, kwargs in (('modules.sfp_intelx.time.sleep', {}), ('modules.sfp_intelx.time.time', {'return_value': NOW})):
            patcher = mock.patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_intelx, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k',
                                   'base_url': 'free.intelx.io', **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def route_intelligent(self, h):
        h.route(BASE + r'intelligent/search$', json=fixture_json('sfp_intelx/intelligent_search.json'), method='POST')
        h.route(BASE + r'intelligent/search/result\?id=e1f3a5c2-8d94-4b9e-a7f2-0c6b1d2e3f40&limit=100$',
                json=fixture_json('sfp_intelx/intelligent_result_page1.json'), times=1)
        h.route(BASE + r'intelligent/search/result\?', json=fixture_json('sfp_intelx/intelligent_result_done.json'))

    def test_opts(self):
        module = sfp_intelx()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_intelx()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_intelx()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_intelx()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_intelx()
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

    def test_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('EMAILADDR', 'steve@spiderfoot.net'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_intelligent_search_records(self):
        with self.harness() as h:
            self.route_intelligent(h)
            events = h.run('EMAILADDR', 'steve@spiderfoot.net')

            search = h.requests[0]
            self.assertEqual('POST', search['method'])
            self.assertEqual('k', search['headers']['x-key'])
            self.assertIn('"term": "steve@spiderfoot.net"', search['postData'])
            self.assertEqual(['LEAKSITE_URL', 'DARKNET_MENTION_URL', 'LEAKSITE_URL'], [e.eventType for e in events])
            self.assertEqual([
                'https://pastebin.com/A1b2C3d4',
                'https://intelx.io/?did=11111111-2222-3333-4444-555555555555',
            ], h.data('LEAKSITE_URL'))
            self.assertEqual(['http://spiderfooxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.onion/forum/thread/42'],
                             h.data('DARKNET_MENTION_URL'))
            # The 2019 paste is older than maxage=90 days; polling stops at status 1.
            self.assertEqual(3, len(h.requests))
            self.assertEqual([], h.unmatched)

    def test_maxage_zero_keeps_old_records(self):
        with self.harness(maxage=0) as h:
            self.route_intelligent(h)
            h.run('EMAILADDR', 'steve@spiderfoot.net')
            self.assertIn('https://pastebin.com/OldOld12', h.data('LEAKSITE_URL'))

    def test_phonebook_for_internet_names(self):
        with self.harness() as h:
            self.route_intelligent(h)
            h.route(BASE + r'phonebook/search$', json=fixture_json('sfp_intelx/phonebook_search.json'), method='POST')
            h.route(BASE + r'phonebook/search/result\?id=2b4d6f80-1a3c-4e5f-9b7d-8c6a4e2f0d1b&limit=100$',
                    json=fixture_json('sfp_intelx/phonebook_result.json'))
            h.run('INTERNET_NAME', 'spiderfoot.net')

            self.assertIn('"target": 0', h.requests[3]['postData'])
            self.assertEqual(['steve@spiderfoot.net'], h.data('EMAILADDR'))
            self.assertEqual(['admin@spiderfoot.net'], h.data('EMAILADDR_GENERIC'))
            self.assertEqual(['www.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual([], h.data('DOMAIN_NAME'))
            # The web.archive.org URL is not on the target.
            self.assertEqual(['https://www.spiderfoot.net/documentation/'], h.data('LINKED_URL_INTERNAL'))
            self.assertEqual([], h.unmatched)

    def test_phonebook_runs_when_intelligent_search_is_refused_or_empty(self):
        for reply in ({'json': {'id': '', 'status': 2}}, {'text': '', 'code': 204}):
            with self.subTest(reply=reply), self.harness() as h:
                h.route(BASE + r'intelligent/search$', **reply)
                h.route(BASE + r'phonebook/search$', json=fixture_json('sfp_intelx/phonebook_search.json'), method='POST')
                h.route(BASE + r'phonebook/search/result\?', json=fixture_json('sfp_intelx/phonebook_result.json'))
                h.run('INTERNET_NAME', 'spiderfoot.net')
                self.assertEqual(['www.spiderfoot.net'], h.data('INTERNET_NAME'))
                self.assertFalse(h.module.errorState)

    def test_phonebook_drops_selectors_not_on_the_target(self):
        # The phonebook matches selectors that only contain the term; those are not target data.
        result = {'status': 1, 'selectors': [
            {'selectorvalue': 'mail.spiderfoot.net', 'selectortype': 2},
            {'selectorvalue': 'spiderfoot.net.attacker.example', 'selectortype': 2},
            {'selectorvalue': 'notspiderfoot.net', 'selectortype': 2},
            {'selectorvalue': 'bob@spiderfoot.net.attacker.example', 'selectortype': 1},
            {'selectorvalue': 'alice@mail.spiderfoot.net', 'selectortype': 1},
            {'selectorvalue': None, 'selectortype': 1},
        ]}
        with self.harness() as h:
            h.route(BASE + r'intelligent/search$', json={'id': '', 'status': 1})
            # A phonebook search reply without 'status' still starts the search.
            h.route(BASE + r'phonebook/search$', json={'id': 'p1'}, method='POST')
            h.route(BASE + r'phonebook/search/result\?id=p1&limit=100$', json=result)
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual(['mail.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual(['alice@mail.spiderfoot.net'], h.data('EMAILADDR'))
            self.assertEqual([], h.unmatched)

    def test_affiliates_and_cohosts_skipped_by_default(self):
        with self.harness() as h:
            self.assertEqual([], h.run('AFFILIATE_IPADDR', '1.2.3.4'))
            self.assertEqual([], h.run('CO_HOSTED_SITE', 'example.org'))
            self.assertEqual([], h.requests)

    def test_rejected_key_sets_errorState(self):
        with self.harness() as h:
            h.route(BASE, text='', code=401)
            self.assertEqual([], h.run('EMAILADDR', 'steve@spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('EMAILADDR', 'admin@spiderfoot.net'))
            self.assertEqual(1, len(h.requests))

    def test_expired_credits_set_errorState(self):
        with self.harness() as h:
            h.route(BASE, text='', code=402)
            h.run('EMAILADDR', 'steve@spiderfoot.net')
            self.assertTrue(h.module.errorState)

    def test_invalid_term_status_emits_nothing(self):
        with self.harness() as h:
            h.route(BASE + r'intelligent/search$', json={'id': '', 'status': 1})
            self.assertEqual([], h.run('PHONE_NUMBER', '+1'))
            self.assertEqual(1, len(h.requests))
            self.assertFalse(h.module.errorState)

    def test_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(BASE, text='<html>gateway timeout</html>')
            self.assertEqual([], h.run('EMAILADDR', 'steve@spiderfoot.net'))

    def test_addedTs_parses_with_and_without_fraction(self):
        self.assertEqual(1767225600000, sfp_intelx.addedTs('2026-01-01T00:00:00Z'))
        self.assertEqual(1767225600000, sfp_intelx.addedTs('2026-01-01T00:00:00.123456Z'))
        self.assertIsNone(sfp_intelx.addedTs('yesterday'))
