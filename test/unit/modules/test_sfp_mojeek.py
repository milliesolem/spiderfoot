# Fixtures (test/unit/modules/fixtures/sfp_mojeek/): replies in the documented Mojeek Search API JSON format,
# plus the live bad-key reply; provenance in test_spiderfoot_search.py.
#
# The module goes through spiderfoot.search.MojeekSearch, whose own tests are in test_spiderfoot_search.py.
import json
import unittest

from modules.sfp_mojeek import sfp_mojeek
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

MJ = r'^https://api\.mojeek\.com/search\?'


class TestModuleMojeek(unittest.TestCase):

    def test_opts(self):
        module = sfp_mojeek()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_mojeek()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_mojeek()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_mojeek()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_mojeek()
        module.setup(sf, dict())

        target = SpiderFootTarget('spiderfoot.net', 'INTERNET_NAME')
        module.setTarget(target)

        evt = SpiderFootEvent('ROOT', 'example data', '', '')
        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def harness(self, **opts):
        return ModuleHarness(sfp_mojeek, self.default_options,
                             opts=dict(self.default_options, _internettlds=['com', 'net', 'org'], **opts),
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_no_api_key_makes_no_request(self):
        for key in ['', '   ']:
            with self.harness(api_key=key) as h:
                self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
                self.assertTrue(h.module.errorState)
                self.assertEqual([], h.requests)

    def test_site_search_with_the_domain_word_yields_internal_links(self):
        with self.harness(api_key='test-key') as h:
            h.route(MJ, json=fixture_json('sfp_mojeek/search_site_spiderfoot.net.json'))
            events = h.run('INTERNET_NAME', 'www.spiderfoot.net')

            # Mojeek's site: needs a word beside it.
            self.assertEqual(['https://api.mojeek.com/search?q=site%3Awww.spiderfoot.net%20spiderfoot&fmt=json&api_key=test-key'],
                             h.urls())
            self.assertEqual(['LINKED_URL_INTERNAL', 'LINKED_URL_INTERNAL', 'RAW_RIR_DATA'], [e.eventType for e in events])
            self.assertEqual(['https://www.spiderfoot.net/', 'https://www.spiderfoot.net/documentation/'],
                             h.data('LINKED_URL_INTERNAL'))
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual('mojeek', raw['provider'])
            self.assertNotIn('test-key', h.data('RAW_RIR_DATA')[0])

    def test_without_a_tld_list_the_host_is_the_word(self):
        with ModuleHarness(sfp_mojeek, self.default_options, opts=dict(self.default_options, api_key='k', _internettlds='')) as h:
            h.route(MJ, json=fixture_json('sfp_mojeek/search_site_spiderfoot.net.json'))
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertIn('q=site%3Aspiderfoot.net%20spiderfoot.net&', h.urls()[0])

    def test_max_results_pages_through_results(self):
        with self.harness(api_key='test-key', max_results=20) as h:
            h.route(r'[?&]s=11&', json=fixture_json('sfp_mojeek/search_page2.json'))
            h.route(MJ, json=fixture_json('sfp_mojeek/search_page1.json'))
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual(2, len(h.requests))
            self.assertEqual(13, len(h.data('LINKED_URL_INTERNAL')))

    def test_bad_key_or_quota_sets_errorState(self):
        for fixture, words in [('error_invalid_key.json', 'Access Denied'), ('error_daily_limit.json', 'Daily Limit Reached')]:
            with self.subTest(fixture=fixture):
                with self.harness(api_key='bad-key-000') as h:
                    errors = []
                    h.module.error = errors.append
                    h.route(MJ, json=fixture_json(f'sfp_mojeek/{fixture}'))
                    self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
                    self.assertTrue(h.module.errorState)
                    self.assertIn(words, errors[0])
                    self.assertNotIn('bad-key-000', errors[0])
                    self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))
                    self.assertEqual(1, len(h.requests))

    def test_transient_failures_skip_only_that_host(self):
        with self.harness(api_key='test-key') as h:
            h.module.error = lambda *a, **kw: None
            h.route(MJ, text='', code=503, times=1)
            h.route(MJ, json=fixture_json('sfp_mojeek/search_site_spiderfoot.net.json'))
            self.assertEqual([], h.run('INTERNET_NAME', 'api.spiderfoot.net'))
            self.assertFalse(h.module.errorState)
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual(['https://www.spiderfoot.net/', 'https://www.spiderfoot.net/documentation/'],
                             h.data('LINKED_URL_INTERNAL'))
