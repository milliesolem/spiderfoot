# Fixtures (test/unit/modules/fixtures/sfp_googlesearch/):
#   cse_site_spiderfoot.net.json  built 2026-11-29 from the documented Search resource
#                                 (developers.google.com/custom-search/v1/reference/rest/v1/Search);
#                                 no key was available, the link values are illustrative
#   cse_page1/2/3.json            the same, three pages of one query with queries.nextPage
#   error_invalid_key.json        live HTTP 400 reply of www.googleapis.com/customsearch/v1 for key=invalid, 2026-11-29
#   error_quota_daily.json        HTTP 429 daily-quota reply (provenance in test_spiderfoot_search.py)
#   error_rate_minute.json        HTTP 429 per-minute reply (constructed)
#
# The module goes through spiderfoot.search.GoogleSearch, whose own tests
# are in test_spiderfoot_search.py.
import json
import unittest
from unittest import mock

from modules.sfp_googlesearch import sfp_googlesearch
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json


class TestModuleGoogleSearch(unittest.TestCase):

    def test_opts(self):
        module = sfp_googlesearch()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_googlesearch()
        module.setup(sf, dict())

    def test_description_and_data_source_note_the_shutdown(self):
        meta = sfp_googlesearch.meta
        self.assertIn('2027-01-01', meta['summary'])
        self.assertIn('2027-01-01', meta['dataSource']['description'])
        self.assertIn('sfp_searxng', meta['summary'])

    def test_watchedEvents_should_return_list(self):
        module = sfp_googlesearch()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_googlesearch()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_googlesearch()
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

    def harness(self, **opts):
        return ModuleHarness(sfp_googlesearch, self.default_options, opts=dict(self.default_options, **opts),
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_no_api_key_makes_no_request(self):
        for key in ['', '   ']:
            with self.harness(api_key=key) as h:
                self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
                self.assertTrue(h.module.errorState)
                self.assertEqual([], h.requests)

    def test_site_search_yields_internal_links(self):
        with self.harness(api_key='test-key') as h:
            h.route(r'^https://www\.googleapis\.com/customsearch/v1\?', json=fixture_json('sfp_googlesearch/cse_site_spiderfoot.net.json'))
            events = h.run('INTERNET_NAME', 'spiderfoot.net')

            self.assertEqual(['LINKED_URL_INTERNAL', 'LINKED_URL_INTERNAL', 'RAW_RIR_DATA'], [e.eventType for e in events])
            # notspiderfoot.net and github.com are not the searched host.
            self.assertEqual(['https://www.spiderfoot.net/', 'https://www.spiderfoot.net/documentation/'],
                             h.data('LINKED_URL_INTERNAL'))
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual('google', raw['provider'])
            self.assertEqual('site:spiderfoot.net', raw['query'])
            self.assertIn({'url': 'https://notspiderfoot.net/page', 'title': 'Look-alike', 'snippet': 'Not the target.'}, raw['items'])
            self.assertTrue(all(e.sourceEvent.eventType == 'INTERNET_NAME' for e in events))

            self.assertEqual(['https://www.googleapis.com/customsearch/v1?q=site%3Aspiderfoot.net'
                              '&cx=013611106330597893267%3Atfgl3wxdtbp&key=test-key'], h.urls())

    def test_links_are_reported_once_across_hosts(self):
        with self.harness(api_key='test-key') as h:
            h.route(r'customsearch/v1', json=fixture_json('sfp_googlesearch/cse_site_spiderfoot.net.json'))
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))
            # The same host is searched once.
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertEqual(2, len(h.requests))

    def test_max_results_pages_through_results(self):
        with self.harness(api_key='test-key', max_results=30) as h:
            h.route(r'[?&]start=11&', json=fixture_json('sfp_googlesearch/cse_page2.json'))
            h.route(r'[?&]start=21&', json=fixture_json('sfp_googlesearch/cse_page3.json'))
            h.route(r'customsearch/v1', json=fixture_json('sfp_googlesearch/cse_page1.json'))
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual(3, len(h.requests))
            self.assertEqual(23, len(h.data('LINKED_URL_INTERNAL')))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_invalid_key_sets_errorState_and_stops_searching(self):
        with self.harness(api_key='invalid') as h:
            errors = []
            h.module.error = errors.append
            h.route(r'customsearch/v1', json=fixture_json('sfp_googlesearch/error_invalid_key.json'), code=400)
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertIn('API_KEY_INVALID', errors[0])
            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))
            self.assertEqual(1, len(h.requests))

    def test_daily_quota_sets_errorState(self):
        with self.harness(api_key='test-key') as h:
            h.module.error = lambda *a, **kw: None
            h.route(r'customsearch/v1', json=fixture_json('sfp_googlesearch/error_quota_daily.json'), code=429)
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_rate_limit_is_retried_then_skips_only_that_host(self):
        with self.harness(api_key='test-key') as h, mock.patch('spiderfoot.search.time.sleep') as sleep:
            h.module.error = lambda *a, **kw: None
            h.route(r'customsearch/v1', json=fixture_json('sfp_googlesearch/error_rate_minute.json'), code=429, times=2)
            h.route(r'customsearch/v1', json=fixture_json('sfp_googlesearch/cse_site_spiderfoot.net.json'))
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertFalse(h.module.errorState)
            self.assertEqual(1, sleep.call_count)
            self.assertEqual(2, len(h.requests))
            # The next host is searched normally.
            h.run('INTERNET_NAME', 'www.spiderfoot.net')
            self.assertEqual(['https://www.spiderfoot.net/', 'https://www.spiderfoot.net/documentation/'],
                             h.data('LINKED_URL_INTERNAL'))

    def test_no_items_or_bad_replies_emit_nothing(self):
        with self.harness(api_key='test-key') as h:
            h.module.error = lambda *a, **kw: None
            h.route(r'customsearch/v1', json={'kind': 'customsearch#search', 'searchInformation': {'totalResults': '0'}}, times=1)
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            h.route(r'customsearch/v1', text='<html>', code=200, times=1)
            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))
            h.route(r'customsearch/v1', text='', code=503, times=1)
            self.assertEqual([], h.run('INTERNET_NAME', 'api.spiderfoot.net'))
            self.assertFalse(h.module.errorState)
            self.assertEqual(3, len(h.requests))
