# Tests for spiderfoot/search.py, the search provider layer used by
# sfp_googlesearch, sfp_searxng, sfp_mojeek, sfp_socialprofiles and sfp_pastebin.
#
# SearXNG fixtures (test/unit/modules/fixtures/sfp_searxng/):
#   search_*.json            built 2026-11-29 with SearXNG's own serialisation at github.com/searxng/searxng
#                            commit 254cb81591b13db0814f1dd2f38e20143839681a: the Result/MainResult msgspec
#                            structs of searx/result_types/_base.py (field order as msgspec 0.22.0 emits it,
#                            text normalised, content equal to the title blanked), calculate_score() and
#                            get_ordered_results() of searx/results.py, get_json_response(), JSONEncoder and
#                            get_translated_errors() of searx/webutils.py. URLs, titles and engines are
#                            illustrative. fixtures/sfp_searxng/make_fixtures.py regenerates them (and the
#                            searxng_*.json fixtures of sfp_socialprofiles and sfp_pastebin).
#   forbidden_403.html       werkzeug 3.1.9 Forbidden.get_body(), what flask.abort(403) in searx/webapp.py
#                            search() sends when format=json is not in search.formats
#   limiter_429.txt          the limiter's reply, botdetection/_helpers.py too_many_requests(); the same
#                            17-byte body came from 4 of 6 public instances listed on searx.space, 2026-11-29
#   blocklist_429.txt        searx/limiter.py filter_request() for a block_ip match (address from TEST-NET-1)
#   botcheck_anubis.html     the HTML (title and heading only; challenge data and client address removed)
#                            that a public instance behind Anubis answered to format=json, 2026-11-29
#   index.html               a SearXNG start page, constructed: where the limiter's link_token check
#                            redirects (botdetection/ip_limit.py)
#   nginx_403.html           nginx's stock 403 page (a reverse proxy refusing the request)
#   error_400_pageno.json    index_error() with SearxParameterException('pageno', 'abc') (searx/exceptions.py)
#   error_500.json           index_error() for a failed search ("search error")
#
# Mojeek fixtures (test/unit/modules/fixtures/sfp_mojeek/):
#   search_*.json            built 2026-11-29 from the documented JSON Response Format
#                            (https://www.mojeek.com/support/api/search/json_response.html): response.status,
#                            response.head (query, nword, words, timer, start, return, exact, results, ...) and
#                            response.results[] (url, title, desc, mres, score, cfs). No key was available;
#                            the links are illustrative.
#   error_invalid_key.json   live HTTP 200 reply of https://api.mojeek.com/search?...&api_key=invalid, 2026-11-29
#   error_daily_limit.json   the documented status "ERROR: Daily Limit Reached" in the same envelope
#
# Fixtures (test/unit/modules/fixtures/sfp_googlesearch/):
#   error_invalid_key.json   live HTTP 400 reply of www.googleapis.com/customsearch/v1 for key=invalid (re-checked 2026-11-29)
#   error_no_key.json        live HTTP 403 reply of the same endpoint without a key, 2026-11-29
#   error_quota_daily.json   HTTP 429 body in the shape of a real customsearch.googleapis.com quota reply quoted in
#                            https://gitlab.com/gitlab-com/gl-infra/reliability/-/issues/23546 (errors[].reason
#                            rateLimitExceeded, ErrorInfo RATE_LIMIT_EXCEEDED with quota_limit metadata), with the
#                            standard API's 'Queries per day' limit; the project number is zeroed
#   error_rate_minute.json   the same with the 'Queries per minute' limit (constructed, not captured)
#   cse_page1/2/3.json       built 2026-11-29 from the documented Search resource
#                            (developers.google.com/custom-search/v1/reference/rest/v1/Search): queries.nextPage
#                            is present while more pages exist; links and totals are illustrative
import base64
import datetime
import json
import unittest
from unittest import mock

from modules.sfp_googlesearch import sfp_googlesearch
from spiderfoot import search
from spiderfoot.search import GoogleSearch, MojeekSearch, SearchItem, SearchResponse, SearXNG
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

CSE = r'^https://www\.googleapis\.com/customsearch/v1\?'


class TestGoogleSearch(unittest.TestCase):

    def setUp(self):
        self.h = ModuleHarness(sfp_googlesearch, self.default_options)
        self.sleep = mock.patch('spiderfoot.search.time.sleep').start()
        self.addCleanup(mock.patch.stopall)
        self.addCleanup(self.h.close)

    def google(self, key='test-key', **kwargs):
        return GoogleSearch(self.h.sf, api_key=key, **kwargs)

    def test_items_carry_url_title_and_snippet(self):
        self.h.route(CSE, json=fixture_json('sfp_googlesearch/cse_site_spiderfoot.net.json'))
        res = self.google().search('site:spiderfoot.net')

        self.assertTrue(res.ok)
        self.assertFalse(res.fatal)
        self.assertEqual('200', res.code)
        self.assertEqual(4, res.total)
        self.assertFalse(res.more)
        self.assertEqual(SearchItem('https://www.spiderfoot.net/', 'SpiderFoot', 'SpiderFoot automates OSINT.'), res.items[0])
        self.assertEqual(['https://www.spiderfoot.net/', 'https://www.spiderfoot.net/documentation/',
                          'https://notspiderfoot.net/page', 'https://github.com/smicallef/spiderfoot'], res.urls)
        self.assertEqual(1, res.requests)

    def test_snippet_line_breaks_are_collapsed(self):
        self.h.route(CSE, json=fixture_json('sfp_googlesearch/cse_page3.json'))
        item = self.google().search('site:spiderfoot.net').items[0]
        self.assertEqual('Page 21 of the SpiderFoot site.', item.snippet)
        self.assertEqual('SpiderFoot page 21\nPage 21 of the SpiderFoot site.', item.text)

    def test_request_encodes_the_whole_query(self):
        self.h.route(CSE, json={'kind': 'customsearch#search'})
        self.google(cse_id='abc:def').search('site:pastebin.com "Jane & Joe #1" +100% Ünï')
        self.assertEqual(
            'https://www.googleapis.com/customsearch/v1?q=site%3Apastebin.com%20%22Jane%20%26%20Joe%20%231%22%20%2B100%25%20%C3%9Cn%C3%AF'
            '&cx=abc%3Adef&key=test-key',
            self.h.urls()[0])

    def test_no_items_is_ok_and_empty(self):
        self.h.route(CSE, json={'kind': 'customsearch#search', 'searchInformation': {'totalResults': '0'}})
        res = self.google().search('site:spiderfoot.net')
        self.assertTrue(res.ok)
        self.assertEqual([], res.items)
        self.assertEqual(0, res.total)

    def test_items_without_link_are_skipped(self):
        self.h.route(CSE, json={'items': [{'title': 'no link'}, 'junk', {'link': 'https://a.example/', 'title': None}]})
        res = self.google().search('x')
        self.assertEqual([SearchItem('https://a.example/', '', '')], res.items)

    def test_pages_until_max_results(self):
        self.h.route(r'[?&]start=11&', json=fixture_json('sfp_googlesearch/cse_page2.json'))
        self.h.route(r'[?&]start=21&', json=fixture_json('sfp_googlesearch/cse_page3.json'))
        self.h.route(CSE, json=fixture_json('sfp_googlesearch/cse_page1.json'))
        res = self.google().search('site:spiderfoot.net', max_results=25)

        self.assertTrue(res.ok)
        self.assertEqual(23, len(res.items))
        self.assertEqual('https://www.spiderfoot.net/page-23/', res.items[-1].url)
        self.assertFalse(res.more)
        self.assertEqual(3, res.requests)
        urls = self.h.urls()
        self.assertNotIn('start=', urls[0])
        self.assertIn('&start=11&', urls[1])
        # The last page only asks for what is still wanted.
        self.assertIn('&num=5&start=21&', urls[2])

    def test_one_page_by_default(self):
        self.h.route(CSE, json=fixture_json('sfp_googlesearch/cse_page1.json'))
        res = self.google().search('site:spiderfoot.net')
        self.assertEqual(10, len(res.items))
        self.assertTrue(res.more)
        self.assertEqual(1, len(self.h.requests))

    def test_paging_stops_at_googles_100_result_limit(self):
        def page(url, kwargs):
            start = int(url.split('start=')[1].split('&')[0]) if 'start=' in url else 1
            num = int(url.split('num=')[1].split('&')[0]) if 'num=' in url else 10
            self.assertLessEqual(start + num, 100)
            return {'code': '200', 'content': json.dumps({
                'queries': {'nextPage': [{'startIndex': start + num}]},
                'items': [{'link': f'https://www.spiderfoot.net/{i}'} for i in range(start, start + num)]})}
        self.h.route(CSE, page)
        res = self.google().search('site:spiderfoot.net', max_results=500)
        self.assertEqual(10, len(self.h.requests))
        self.assertEqual(99, len(res.items))

    def test_bad_key_is_fatal(self):
        self.h.route(CSE, json=fixture_json('sfp_googlesearch/error_invalid_key.json'), code=400)
        res = self.google(key='invalid').search('site:spiderfoot.net')

        self.assertEqual(search.AUTH, res.status)
        self.assertTrue(res.fatal)
        self.assertEqual('400', res.code)
        self.assertEqual('HTTP 400, API_KEY_INVALID: API key not valid. Please pass a valid API key.', res.error)
        self.assertEqual(1, len(self.h.requests))

    def test_missing_or_unauthorised_key_is_fatal(self):
        self.h.route(CSE, json=fixture_json('sfp_googlesearch/error_no_key.json'), code=403)
        res = self.google().search('site:spiderfoot.net')
        self.assertEqual(search.AUTH, res.status)
        self.assertTrue(res.fatal)
        self.assertEqual('HTTP 403, ACCESS_DENIED: Permission denied on the service.', res.error)

    def test_daily_quota_is_fatal_and_not_retried(self):
        self.h.route(CSE, json=fixture_json('sfp_googlesearch/error_quota_daily.json'), code=429)
        res = self.google().search('site:spiderfoot.net')
        self.assertEqual(search.QUOTA, res.status)
        self.assertTrue(res.fatal)
        self.assertTrue(res.error.startswith("HTTP 429, RATE_LIMIT_EXCEEDED: Quota exceeded for quota metric 'Queries' and limit 'Queries per day'"))
        self.assertEqual(1, len(self.h.requests))
        self.sleep.assert_not_called()

    def test_per_minute_limit_is_retried_after_waiting(self):
        self.h.route(CSE, json=fixture_json('sfp_googlesearch/error_rate_minute.json'), code=429,
                     headers={'Retry-After': '3'}, times=1)
        self.h.route(CSE, json=fixture_json('sfp_googlesearch/cse_site_spiderfoot.net.json'))
        res = self.google().search('site:spiderfoot.net')
        self.assertTrue(res.ok)
        self.assertEqual(4, len(res.items))
        self.assertEqual(2, res.requests)
        self.sleep.assert_called_once_with(3.0)

    def test_per_minute_limit_that_persists_is_not_fatal(self):
        self.h.route(CSE, json=fixture_json('sfp_googlesearch/error_rate_minute.json'), code=429,
                     headers={'Retry-After': '3600'})
        res = self.google().search('site:spiderfoot.net')
        self.assertEqual(search.RATE_LIMITED, res.status)
        self.assertFalse(res.fatal)
        self.assertEqual(2, len(self.h.requests))
        # A long Retry-After is capped.
        self.sleep.assert_called_once_with(10.0)

    def test_transient_and_malformed_replies(self):
        cases = [
            ('server error', dict(json={'error': {'code': 500, 'message': 'Backend Error', 'status': 'INTERNAL'}}, code=500),
             search.UNAVAILABLE, 'HTTP 500, INTERNAL: Backend Error'),
            ('no reply', dict(code=None), search.UNAVAILABLE, 'no reply from Google Programmable Search'),
            ('not json', dict(text='<html>oops</html>'), search.INVALID_RESPONSE, 'the reply is not a JSON object'),
            ('bad request', dict(json={'error': {'code': 400, 'message': 'Request contains an invalid argument.',
                                                 'status': 'INVALID_ARGUMENT'}}, code=400),
             search.BAD_REQUEST, 'HTTP 400, INVALID_ARGUMENT: Request contains an invalid argument.'),
            ('html error page', dict(text='<html>502</html>', code=502), search.UNAVAILABLE, 'HTTP 502, HTTP 502'),
        ]
        for name, kwargs, status, error in cases:
            with self.subTest(case=name):
                self.h.routes.clear()
                self.h.route(CSE, **kwargs)
                res = self.google().search('site:spiderfoot.net')
                self.assertEqual(status, res.status)
                self.assertFalse(res.fatal)
                self.assertEqual(error, res.error)
                self.assertEqual([], res.items)

    def test_endpoint_gone_is_fatal(self):
        self.h.route(CSE, text='Not Found', code=404)
        res = self.google().search('site:spiderfoot.net')
        self.assertEqual(search.GONE, res.status)
        self.assertTrue(res.fatal)

    def test_errors_after_the_shutdown_date_say_so(self):
        self.h.route(CSE, json=fixture_json('sfp_googlesearch/error_no_key.json'), code=403)
        provider = self.google()
        provider.today = lambda: GoogleSearch.SUNSET
        res = provider.search('site:spiderfoot.net')
        self.assertTrue(res.error.endswith('(Google discontinued the Custom Search JSON API on 2027-01-01)'))

    def test_error_text_never_carries_the_key(self):
        self.h.route(CSE, json={'error': {'code': 400, 'message': 'bad key secret-key-123 in https://x/?key=secret-key-123',
                                          'status': 'INVALID_ARGUMENT'}}, code=400)
        res = self.google(key='secret-key-123').search('site:spiderfoot.net')
        self.assertNotIn('secret-key-123', res.error)
        self.assertNotIn('secret-key-123', res.to_json())

    def test_failure_on_a_later_page_keeps_earlier_items(self):
        self.h.route(r'[?&]start=11&', json=fixture_json('sfp_googlesearch/error_quota_daily.json'), code=429)
        self.h.route(CSE, json=fixture_json('sfp_googlesearch/cse_page1.json'))
        res = self.google().search('site:spiderfoot.net', max_results=30)
        self.assertEqual(search.QUOTA, res.status)
        self.assertTrue(res.fatal)
        self.assertEqual(10, len(res.items))

    def test_unconfigured_or_empty_query_makes_no_request(self):
        for provider, query, status in [(self.google(key=''), 'x', search.AUTH),
                                        (self.google(cse_id=''), 'x', search.AUTH),
                                        (self.google(), '', search.BAD_REQUEST)]:
            res = provider.search(query)
            self.assertEqual(status, res.status)
        self.assertFalse(self.google(key=' ').configured)
        self.assertEqual([], self.h.requests)

    def test_bad_max_results_falls_back_to_one_page(self):
        self.h.route(CSE, json=fixture_json('sfp_googlesearch/cse_page1.json'))
        for value in ['abc', None, 0, -3]:
            self.google().search('x', max_results=value)
        self.assertEqual(4, len(self.h.requests))

    def test_short_pages_follow_the_stated_next_page(self):
        # Google can return fewer items than num (it drops near-duplicates) while
        # queries.nextPage still starts a full page later; asking from the end of
        # the short page would repeat results and spend an extra query.
        def page(url, kwargs):
            start = int(url.split('start=')[1].split('&')[0]) if 'start=' in url else 1
            return {'code': '200', 'content': json.dumps({
                'queries': {'nextPage': [{'startIndex': start + 10}]},
                'items': [{'link': f'https://www.spiderfoot.net/{i}'} for i in range(start, start + 9)]})}
        self.h.route(CSE, page)
        res = self.google().search('site:spiderfoot.net', max_results=27)
        self.assertEqual(3, res.requests)
        self.assertEqual(27, len(res.items))
        urls = self.h.urls()
        self.assertIn('&start=11&', urls[1])
        self.assertIn('&num=9&start=21&', urls[2])

    def test_duplicate_links_across_pages_are_dropped(self):
        self.h.route(r'[?&]start=11&', json={'items': [{'link': 'https://www.spiderfoot.net/page-1/'}, {'link': 'https://new.example/'}]})
        self.h.route(CSE, json=fixture_json('sfp_googlesearch/cse_page1.json'))
        res = self.google().search('x', max_results=20)
        self.assertEqual(11, len(res.items))
        self.assertEqual('https://new.example/', res.items[-1].url)

    def test_requests_use_the_module_timeout_and_user_agent(self):
        self.h.route(CSE, json={})
        self.google(timeout=7, useragent='UA/1').search('x')
        self.assertEqual(7, self.h.requests[0]['timeout'])
        self.assertEqual('UA/1', self.h.requests[0]['useragent'])

    def test_response_serialises_for_raw_rir_data(self):
        res = SearchResponse('google', 'q', items=[SearchItem('https://a/', 'A', 'snip')], total=1)
        self.assertEqual({'provider': 'google', 'query': 'q', 'status': 'ok', 'code': None, 'error': None, 'total': 1,
                          'more': False, 'warnings': [],
                          'items': [{'url': 'https://a/', 'title': 'A', 'snippet': 'snip'}]}, res.as_dict())

    def test_provider_registry(self):
        self.assertEqual({'searxng': SearXNG, 'mojeek': MojeekSearch, 'google': GoogleSearch}, search.PROVIDERS)
        self.assertEqual(('auto', 'searxng', 'mojeek', 'google'), search.METHODS)

    def test_google_is_available_until_its_shutdown(self):
        provider = self.google()
        provider.today = lambda: GoogleSearch.SUNSET - datetime.timedelta(days=1)
        self.assertTrue(provider.available)
        provider.today = lambda: GoogleSearch.SUNSET
        self.assertFalse(provider.available)


SX = r'^https://searx\.example\.org/search\?'


class TestSearXNG(unittest.TestCase):

    def setUp(self):
        self.h = ModuleHarness(sfp_googlesearch, self.default_options)
        self.sleep = mock.patch('spiderfoot.search.time.sleep').start()
        self.addCleanup(mock.patch.stopall)
        self.addCleanup(self.h.close)

    def searx(self, url='https://searx.example.org', **kwargs):
        return SearXNG(self.h.sf, base_url=url, **kwargs)

    def test_items_carry_url_title_and_snippet(self):
        self.h.route(SX, json=fixture_json('sfp_searxng/search_site_spiderfoot.net.json'))
        res = self.searx().search('site:spiderfoot.net')

        self.assertTrue(res.ok)
        self.assertEqual('searxng', res.provider)
        self.assertEqual(SearchItem('https://www.spiderfoot.net/', 'SpiderFoot',
                                    'SpiderFoot automates OSINT so you can focus on what is important.'), res.items[0])
        self.assertEqual(['https://www.spiderfoot.net/', 'https://www.spiderfoot.net/documentation/',
                          'https://notspiderfoot.net/page', 'https://github.com/smicallef/spiderfoot'], res.urls)
        # SearXNG blanks content that repeats the title.
        self.assertEqual('', res.items[3].snippet)
        self.assertIsNone(res.total)
        self.assertEqual([], res.warnings)
        self.assertEqual(['https://searx.example.org/search?q=site%3Aspiderfoot.net&format=json&pageno=1'], self.h.urls())
        self.assertEqual({'Accept': 'application/json'}, self.h.requests[0]['headers'])

    def test_one_page_by_default_keeps_all_its_results(self):
        self.h.route(SX, json=fixture_json('sfp_searxng/search_page1.json'))
        res = self.searx().search('site:spiderfoot.net')
        self.assertEqual(12, len(res.items))
        self.assertEqual(1, res.requests)

    def test_pages_until_max_results_or_no_new_results(self):
        self.h.route(r'&pageno=1(&|$)', json=fixture_json('sfp_searxng/search_page1.json'))
        self.h.route(r'&pageno=2(&|$)', json=fixture_json('sfp_searxng/search_page2.json'))
        self.h.route(r'&pageno=3(&|$)', json=fixture_json('sfp_searxng/search_empty.json'))
        res = self.searx().search('site:spiderfoot.net', max_results=25)
        # page 2 repeats page-12 and adds 13-20; with 9 results it is taken as the last
        self.assertEqual(20, len(res.items))
        self.assertEqual('https://www.spiderfoot.net/page-20/', res.items[-1].url)
        self.assertEqual(2, res.requests)
        self.assertFalse(res.more)
        self.assertTrue(res.ok)

    def test_a_short_page_is_the_last(self):
        self.h.route(SX, json=fixture_json('sfp_searxng/search_site_spiderfoot.net.json'))
        res = self.searx().search('site:spiderfoot.net', max_results=50)
        self.assertEqual(4, len(res.items))
        self.assertEqual(1, res.requests)

    def test_max_results_truncates_a_page(self):
        self.h.route(SX, json=fixture_json('sfp_searxng/search_page1.json'))
        res = self.searx().search('site:spiderfoot.net', max_results=5)
        self.assertEqual(5, len(res.items))
        self.assertTrue(res.more)
        self.assertEqual(1, res.requests)

    def test_a_repeated_page_ends_paging(self):
        self.h.route(SX, json=fixture_json('sfp_searxng/search_page1.json'))
        res = self.searx().search('site:spiderfoot.net', max_results=50)
        self.assertEqual(2, res.requests)
        self.assertEqual(12, len(res.items))

    def test_paging_stops_after_max_pages(self):
        def page(url, kwargs):
            n = int(url.split('pageno=')[1].split('&')[0])
            return {'code': '200', 'content': json.dumps({'results': [
                {'url': f'https://www.spiderfoot.net/{n}-{i}'} for i in range(10)]})}
        self.h.route(SX, page)
        res = self.searx().search('site:spiderfoot.net', max_results=100)
        self.assertEqual(SearXNG.max_pages, res.requests)
        self.assertEqual(50, len(res.items))

    def test_request_encodes_the_query_and_options(self):
        self.h.route(SX, json=fixture_json('sfp_searxng/search_empty.json'))
        provider = self.searx(engines=' duckduckgo, mojeek ,', categories='general', language='en-US', safesearch=1)
        res = provider.search('"Jane & Joe #1" site:linkedin.com')
        self.assertTrue(res.ok)
        self.assertEqual([], res.items)
        self.assertEqual('https://searx.example.org/search?q=%22Jane%20%26%20Joe%20%231%22%20site%3Alinkedin.com'
                         '&format=json&pageno=1&engines=duckduckgo%2Cmojeek&categories=general&language=en-US&safesearch=1',
                         self.h.urls()[0])

    def test_base_url_forms(self):
        cases = [
            ('https://searx.example.org', 'https://searx.example.org'),
            ('https://searx.example.org/', 'https://searx.example.org'),
            ('  https://searx.example.org/search  ', 'https://searx.example.org'),
            ('HTTPS://Searx.Example.org:8443/searxng/', 'https://searx.example.org:8443/searxng'),
            ('http://[2001:db8::1]:8888', 'http://[2001:db8::1]:8888'),
            ('http://127.0.0.1:8888/searxng/search/', 'http://127.0.0.1:8888/searxng'),
        ]
        for given, base in cases:
            with self.subTest(url=given):
                provider = self.searx(given)
                self.assertTrue(provider.configured, provider.problem)
                self.assertEqual(base, provider.base_url)

    def test_bad_settings_make_no_request(self):
        cases = [
            ('', {}, 'no SearXNG instance URL set'),
            ('searx.example.org', {}, 'must start with http:// or https://'),
            ('ftp://searx.example.org', {}, 'must start with http:// or https://'),
            ('https://searx.example.org/?token=abc', {}, 'must not carry a query string'),
            ('https://searx.example.org', {'language': 'english'}, "'english' is not a SearXNG language code"),
            ('https://searx.example.org', {'safesearch': '3'}, 'safesearch must be 0, 1 or 2'),
            ('https://searx.example.org', {'auth_header': 'no-colon-here'}, "written as 'Name: value'"),
            ('https://searx.example.org', {'auth_header': 'Bad Name: x'}, "written as 'Name: value'"),
        ]
        for url, kwargs, problem in cases:
            with self.subTest(url=url, **kwargs):
                provider = self.searx(url, **kwargs)
                self.assertFalse(provider.configured)
                self.assertIn(problem, provider.problem)
                res = provider.search('site:spiderfoot.net')
                self.assertEqual(search.AUTH, res.status)
                self.assertTrue(res.fatal)
                self.assertIn(problem, res.error)
        self.assertEqual([], self.h.requests)
        self.assertFalse(self.searx('').attempted)
        self.assertTrue(self.searx('searx.example.org').attempted)

    def test_language_and_safesearch_values_the_instance_accepts(self):
        for language in ['', 'en', 'en-US', 'de-ch', 'all', 'auto', 'zh-HK']:
            self.assertTrue(self.searx(language=language).configured, language)
        for safesearch in ['', '0', '1', '2', 0, 2, None]:
            self.assertTrue(self.searx(safesearch=safesearch).configured, safesearch)

    def test_extra_header_and_basic_auth(self):
        self.h.route(SX, json=fixture_json('sfp_searxng/search_empty.json'))
        self.searx(auth_header='X-Proxy-Token: tok-0123456789', username='spider', password='p@ss:word').search('x')
        headers = self.h.requests[0]['headers']
        self.assertEqual('tok-0123456789', headers['X-Proxy-Token'])
        self.assertEqual('Basic ' + base64.b64encode(b'spider:p@ss:word').decode(), headers['Authorization'])
        # Credentials are never in the URL that fetchUrl logs.
        self.assertNotIn('tok-0123456789', self.h.urls()[0])
        self.assertNotIn('spider', self.h.urls()[0])

    def test_an_authorization_header_replaces_basic_auth(self):
        self.h.route(SX, json=fixture_json('sfp_searxng/search_empty.json'))
        self.searx(auth_header='Authorization: Bearer tok-0123456789', username='u', password='p').search('x')
        self.assertEqual('Bearer tok-0123456789', self.h.requests[0]['headers']['Authorization'])

    def test_user_and_password_in_the_url_become_basic_auth(self):
        self.h.route(SX, json=fixture_json('sfp_searxng/search_empty.json'))
        provider = self.searx('https://spider:s%40cret@searx.example.org/')
        self.assertEqual('https://searx.example.org', provider.base_url)
        provider.search('x')
        self.assertEqual('Basic ' + base64.b64encode(b'spider:s@cret').decode(), self.h.requests[0]['headers']['Authorization'])
        self.assertNotIn('s%40cret', self.h.urls()[0])

    def test_credentials_never_reach_errors_or_raw_data(self):
        token, password = 'tok-0123456789abcdef', 'hunter2-hunter2'
        basic = base64.b64encode(f'u:{password}'.encode()).decode()
        self.h.route(SX, json={'error': f'bad {token} Bearer {token} {password} {basic}'}, code=400)
        res = self.searx(auth_header=f'Authorization: Bearer {token}', username='u', password=password).search('x')
        self.assertEqual(search.BAD_REQUEST, res.status)
        for secret in (token, password, basic):
            self.assertNotIn(secret, res.error)
            self.assertNotIn(secret, res.to_json())

    def test_json_format_disabled_is_fatal_with_instructions(self):
        self.h.route(SX, text=fixture_text('sfp_searxng/forbidden_403.html'), code=403,
                     headers={'Content-Type': 'text/html; charset=utf-8'})
        res = self.searx().search('site:spiderfoot.net')
        self.assertEqual(search.AUTH, res.status)
        self.assertTrue(res.fatal)
        self.assertEqual('HTTP 403: the instance at https://searx.example.org does not allow format=json. Add json to '
                         'search.formats in its settings.yml (search: formats: [html, json]) and restart it.', res.error)
        self.assertEqual(1, res.requests)

    def test_a_proxy_refusing_the_request_is_fatal(self):
        for code, fixture, words in [('403', 'nginx_403.html', 'check the extra header and basic-auth options'),
                                     ('401', 'nginx_403.html', 'asks for credentials')]:
            with self.subTest(code=code):
                self.h.routes.clear()
                self.h.route(SX, text=fixture_text(f'sfp_searxng/{fixture}'), code=int(code))
                res = self.searx().search('x')
                self.assertEqual(search.AUTH, res.status)
                self.assertIn(words, res.error)

    def test_limiter_refusal_is_fatal_and_not_retried(self):
        for fixture, body in [('limiter_429.txt', 'Too Many Requests'), ('blocklist_429.txt', 'IP is on BLOCKLIST')]:
            with self.subTest(fixture=fixture):
                self.h.routes.clear()
                self.h.requests.clear()
                self.h.route(SX, text=fixture_text(f'sfp_searxng/{fixture}'), code=429,
                             headers={'Content-Type': 'text/html; charset=utf-8'})
                res = self.searx().search('site:spiderfoot.net')
                self.assertEqual(search.BLOCKED, res.status)
                self.assertTrue(res.fatal)
                self.assertTrue(res.error.startswith(f'HTTP 429, {body}'))
                self.assertIn('pass_ip in limiter.toml', res.error)
                self.assertEqual(1, len(self.h.requests))
        self.sleep.assert_not_called()

    def test_other_rate_limits_are_retried_and_not_fatal(self):
        self.h.route(SX, text='<html><title>429 Too Many Requests</title></html>', code=429,
                     headers={'Retry-After': '4'}, times=1)
        self.h.route(SX, json=fixture_json('sfp_searxng/search_site_spiderfoot.net.json'))
        res = self.searx().search('site:spiderfoot.net')
        self.assertTrue(res.ok)
        self.assertEqual(2, res.requests)
        self.sleep.assert_called_once_with(4.0)

    def test_html_instead_of_json_is_fatal(self):
        cases = [
            (dict(text=fixture_text('sfp_searxng/botcheck_anubis.html')), "(Making sure you're not a bot!)"),
            (dict(text=fixture_text('sfp_searxng/index.html'), realurl='https://searx.example.org/'),
             '(SearXNG), after a redirect to / instead of JSON'),
        ]
        for kwargs, words in cases:
            with self.subTest(words=words):
                self.h.routes.clear()
                self.h.route(SX, **kwargs)
                res = self.searx().search('x')
                self.assertEqual(search.BLOCKED, res.status)
                self.assertTrue(res.fatal)
                self.assertIn(words, res.error)
                self.assertIn('pass_ip in limiter.toml', res.error)

    def test_other_failures(self):
        cases = [
            ('bad parameter', dict(json=fixture_json('sfp_searxng/error_400_pageno.json'), code=400),
             search.BAD_REQUEST, 'HTTP 400, Invalid value abc for parameter pageno'),
            ('search error', dict(json=fixture_json('sfp_searxng/error_500.json'), code=500),
             search.UNAVAILABLE, 'HTTP 500, search error'),
            ('proxy error', dict(text='<html>502 Bad Gateway</html>', code=502), search.UNAVAILABLE, 'HTTP 502'),
            ('no reply', dict(code=None), search.UNAVAILABLE, 'no reply from SearXNG'),
            ('not json', dict(text='results: none'), search.INVALID_RESPONSE, "the reply is not SearXNG's JSON (no results list)"),
            ('json without results', dict(json={'query': 'x'}), search.INVALID_RESPONSE, "the reply is not SearXNG's JSON (no results list)"),
        ]
        for name, kwargs, status, error in cases:
            with self.subTest(case=name):
                self.h.routes.clear()
                self.h.route(SX, **kwargs)
                res = self.searx().search('x')
                self.assertEqual(status, res.status)
                self.assertFalse(res.fatal)
                self.assertEqual(error, res.error)

    def test_wrong_address_is_fatal(self):
        self.h.route(SX, text='<html>Not Found</html>', code=404)
        res = self.searx('https://searx.example.org/').search('x')
        self.assertEqual(search.GONE, res.status)
        self.assertTrue(res.fatal)
        self.assertIn('no SearXNG search endpoint at https://searx.example.org/search', res.error)

    def test_unresponsive_engines_are_reported_once(self):
        self.h.route(SX, json=fixture_json('sfp_searxng/search_unresponsive.json'))
        provider = self.searx()
        first = provider.search('site:spiderfoot.net')
        self.assertTrue(first.ok)
        self.assertEqual(2, len(first.items))
        self.assertEqual(['engines that did not answer: brave (Suspended: too many requests), google (CAPTCHA)'], first.warnings)
        self.assertIn('engines that did not answer', first.to_json())
        second = provider.search('site:www.spiderfoot.net')
        self.assertEqual([], second.warnings)

    def test_no_results_because_engines_failed_is_unavailable(self):
        self.h.route(SX, json=fixture_json('sfp_searxng/search_empty_unresponsive.json'))
        res = self.searx().search('site:spiderfoot.net')
        self.assertEqual(search.UNAVAILABLE, res.status)
        self.assertFalse(res.fatal)
        self.assertEqual('no results; engines that did not answer: brave (Suspended: too many requests), '
                         'duckduckgo (timeout), google (CAPTCHA)', res.error)

    def test_no_results_is_ok_and_empty(self):
        self.h.route(SX, json=fixture_json('sfp_searxng/search_empty.json'))
        res = self.searx().search('"Jane Example" site:linkedin.com')
        self.assertTrue(res.ok)
        self.assertEqual([], res.items)
        self.assertFalse(res.more)

    def test_results_without_a_web_url_are_skipped(self):
        self.h.route(SX, json={'results': ['junk', {'title': 'no url'}, {'url': None}, {'url': 'mailto:a@b.c'},
                                           {'url': 'https://a.example/', 'title': None, 'content': None}],
                               'number_of_results': 1200})
        res = self.searx().search('x')
        self.assertEqual([SearchItem('https://a.example/', '', '')], res.items)
        # Older releases send number_of_results (0 when unknown).
        self.assertEqual(1200, res.total)

    def test_requests_use_the_module_timeout_and_user_agent(self):
        self.h.route(SX, json=fixture_json('sfp_searxng/search_empty.json'))
        self.searx(timeout=7, useragent='UA/1').search('x')
        self.assertEqual(7, self.h.requests[0]['timeout'])
        self.assertEqual('UA/1', self.h.requests[0]['useragent'])


MJ = r'^https://api\.mojeek\.com/search\?'


class TestMojeekSearch(unittest.TestCase):

    def setUp(self):
        self.h = ModuleHarness(sfp_googlesearch, self.default_options)
        self.sleep = mock.patch('spiderfoot.search.time.sleep').start()
        self.addCleanup(mock.patch.stopall)
        self.addCleanup(self.h.close)

    def mojeek(self, key='test-key', **kwargs):
        return MojeekSearch(self.h.sf, api_key=key, **kwargs)

    def test_items_carry_url_title_and_snippet(self):
        self.h.route(MJ, json=fixture_json('sfp_mojeek/search_site_spiderfoot.net.json'))
        res = self.mojeek().search('site:spiderfoot.net spiderfoot')
        self.assertTrue(res.ok)
        self.assertEqual(4, res.total)
        self.assertFalse(res.more)
        self.assertEqual(SearchItem('https://www.spiderfoot.net/', 'SpiderFoot',
                                    'SpiderFoot automates OSINT so you can focus on what is important.'), res.items[0])
        self.assertEqual(['https://api.mojeek.com/search?q=site%3Aspiderfoot.net%20spiderfoot&fmt=json&api_key=test-key'],
                         self.h.urls())
        self.assertEqual('https://api.mojeek.com/search?q=site%3Aspiderfoot.net%20spiderfoot&fmt=json&api_key=XXX',
                         self.h.sf.removeUrlCreds(self.h.urls()[0]))

    def test_pages_with_s_and_t(self):
        self.h.route(r'[?&]s=11&', json=fixture_json('sfp_mojeek/search_page2.json'))
        self.h.route(MJ, json=fixture_json('sfp_mojeek/search_page1.json'))
        res = self.mojeek().search('site:spiderfoot.net spiderfoot', max_results=15)
        self.assertEqual(13, len(res.items))
        self.assertFalse(res.more)
        self.assertEqual(2, res.requests)
        self.assertNotIn('&s=', self.h.urls()[0])
        self.assertIn('&s=11&t=5&', self.h.urls()[1])

    def test_bad_key_is_fatal(self):
        # Mojeek answers a bad key with HTTP 200 and another status.
        self.h.route(MJ, json=fixture_json('sfp_mojeek/error_invalid_key.json'))
        res = self.mojeek(key='bad-key-000').search('x')
        self.assertEqual(search.AUTH, res.status)
        self.assertTrue(res.fatal)
        self.assertEqual('200', res.code)
        self.assertEqual('Mojeek status: Access Denied: invalid key/password', res.error)

    def test_daily_limit_is_fatal(self):
        self.h.route(MJ, json=fixture_json('sfp_mojeek/error_daily_limit.json'))
        res = self.mojeek().search('x')
        self.assertEqual(search.QUOTA, res.status)
        self.assertTrue(res.fatal)
        self.assertEqual('Mojeek status: ERROR: Daily Limit Reached', res.error)

    def test_http_failures(self):
        cases = [
            ('no key', dict(text='', code=403), search.AUTH, True),
            ('rate limited', dict(text='', code=429), search.RATE_LIMITED, False),
            ('server error', dict(text='', code=500), search.UNAVAILABLE, False),
            ('not json', dict(text='<html></html>'), search.INVALID_RESPONSE, False),
            ('other status', dict(json={'response': {'status': 'ERROR: Bad query'}}), search.BAD_REQUEST, False),
            ('gone', dict(text='', code=404), search.GONE, True),
        ]
        for name, kwargs, status, fatal in cases:
            with self.subTest(case=name):
                self.h.routes.clear()
                self.h.route(MJ, **kwargs)
                res = self.mojeek().search('x')
                self.assertEqual(status, res.status)
                self.assertEqual(fatal, res.fatal)

    def test_key_never_in_errors(self):
        self.h.route(MJ, json={'response': {'status': 'Access Denied: key secret-key-123 is not valid'}})
        res = self.mojeek(key='secret-key-123').search('x')
        self.assertNotIn('secret-key-123', res.error)
        self.assertNotIn('secret-key-123', res.to_json())

    def test_no_key_makes_no_request(self):
        res = self.mojeek(key=' ').search('x')
        self.assertEqual(search.AUTH, res.status)
        self.assertEqual('no Mojeek Search API key set', res.error)
        self.assertEqual([], self.h.requests)


class TestProviderChoice(unittest.TestCase):

    def setUp(self):
        self.h = ModuleHarness(sfp_googlesearch, self.default_options)
        self.addCleanup(self.h.close)

    def providers(self, **kwargs):
        return search.candidates(self.h.sf, **kwargs)

    def test_candidates_come_in_preference_order(self):
        names = [p.name for p in self.providers()]
        self.assertEqual(['searxng', 'mojeek', 'google'], names)

    def test_auto_takes_the_first_configured(self):
        all_three = dict(searxng_url='https://searx.example.org', mojeek_api_key='m', google_api_key='g')
        self.assertEqual('searxng', search.pick(self.providers(**all_three)).name)
        self.assertEqual('mojeek', search.pick(self.providers(mojeek_api_key='m', google_api_key='g'), 'auto').name)
        self.assertEqual('google', search.pick(self.providers(google_api_key='g'), 'auto').name)
        self.assertIsNone(search.pick(self.providers(), 'auto'))
        # A misconfigured SearXNG is skipped.
        self.assertEqual('google', search.pick(self.providers(searxng_url='searx.example.org', google_api_key='g')).name)

    def test_a_named_method_takes_only_that_provider(self):
        all_three = dict(searxng_url='https://searx.example.org', mojeek_api_key='m', google_api_key='g')
        self.assertEqual('google', search.pick(self.providers(**all_three), 'google').name)
        self.assertEqual('mojeek', search.pick(self.providers(**all_three), ' Mojeek ').name)
        self.assertIsNone(search.pick(self.providers(google_api_key='g'), 'searxng'))

    def test_unknown_methods_mean_auto(self):
        self.assertEqual('google', search.pick(self.providers(google_api_key='g'), 'bing').name)
        self.assertEqual('google', search.pick(self.providers(google_api_key='g'), None).name)

    def test_auto_skips_google_after_its_shutdown(self):
        providers = self.providers(google_api_key='g')
        providers[-1].today = lambda: GoogleSearch.SUNSET
        self.assertIsNone(search.pick(providers, 'auto'))
        # Asked for by name it is still tried, and its errors then say why.
        self.assertEqual('google', search.pick(providers, 'google').name)

    def test_choose_explains_why_nothing_was_chosen(self):
        cases = [
            (dict(), 'auto', ['You enabled sfp_x but set no search provider: set searxng_url (your own SearXNG instance), '
                              'mojeek_api_key or google_api_key (Google, until 2027-01-01).']),
            (dict(google_api_key='g'), 'searxng', ["You enabled sfp_x with search method 'searxng', but no SearXNG instance URL set."]),
            (dict(searxng_url='searx.example.org'), 'auto',
             ['SearXNG is set up but cannot be used: the SearXNG URL must start with http:// or https:// and name a host.',
              'You enabled sfp_x and no other search provider is set up.']),
            # Named and misconfigured: reported once.
            (dict(searxng_url='searx.example.org'), 'searxng',
             ['SearXNG is set up but cannot be used: the SearXNG URL must start with http:// or https:// and name a host.']),
        ]
        for kwargs, method, messages in cases:
            with self.subTest(method=method, **kwargs):
                chosen, problems = search.choose(self.providers(**kwargs), method, 'sfp_x')
                self.assertIsNone(chosen)
                self.assertEqual(messages, problems)

    def test_choose_after_the_google_shutdown(self):
        providers = self.providers(google_api_key='g')
        providers[-1].today = lambda: GoogleSearch.SUNSET
        chosen, problems = search.choose(providers, 'auto', 'sfp_x')
        self.assertIsNone(chosen)
        self.assertEqual(['You enabled sfp_x with only a Google API key, but Google discontinued the Custom Search JSON API '
                          'on 2027-01-01: set searxng_url or mojeek_api_key.'], problems)

    def test_auto_falls_back_to_the_next_configured_provider(self):
        providers = self.providers(searxng_url='https://searx.example.org', mojeek_api_key='m', google_api_key='g')
        searxng, mojeek, google = providers
        self.assertIs(mojeek, search.fallback(providers, 'auto', [searxng]))
        self.assertIs(google, search.fallback(providers, 'bing', [searxng, mojeek]))
        self.assertIsNone(search.fallback(providers, 'auto', providers))
        # Only configured providers (Mojeek without a key is passed over), and Google only until its shutdown.
        two = self.providers(searxng_url='https://searx.example.org', google_api_key='g')
        self.assertIs(two[2], search.fallback(two, 'auto', [two[0]]))
        google.today = lambda: GoogleSearch.SUNSET
        self.assertIsNone(search.fallback(providers, 'auto', [searxng, mojeek]))

    def test_a_named_method_never_falls_back(self):
        providers = self.providers(searxng_url='https://searx.example.org', mojeek_api_key='m', google_api_key='g')
        for method in ('searxng', ' SearXNG ', 'mojeek', 'google'):
            with self.subTest(method=method):
                self.assertIsNone(search.fallback(providers, method, [providers[0]]))

    def test_choose_reports_a_skipped_provider_and_uses_the_next(self):
        chosen, problems = search.choose(self.providers(searxng_url='https://x/?a=b', mojeek_api_key='m'), 'auto', 'sfp_x')
        self.assertEqual('mojeek', chosen.name)
        self.assertEqual(1, len(problems))
        self.assertIn('must not carry a query string', problems[0])


class TestScrub(unittest.TestCase):

    def setUp(self):
        self.h = ModuleHarness(sfp_googlesearch, self.default_options)
        self.addCleanup(self.h.close)

    def test_short_secrets_do_not_mangle_messages(self):
        provider = SearXNG(self.h.sf, base_url='https://searx.example.org', username='u', password='p')
        self.assertEqual('HTTP 400, parameter pageno', provider._scrub('HTTP 400, parameter pageno'))

    def test_a_whole_header_value_is_masked_before_its_parts(self):
        provider = SearXNG(self.h.sf, base_url='https://searx.example.org', auth_header='Authorization: Bearer tok-0123456789')
        self.assertEqual('got XXX and XXX', provider._scrub('got Bearer tok-0123456789 and tok-0123456789'))
