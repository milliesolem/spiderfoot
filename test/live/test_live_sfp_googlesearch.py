import json
import os
import unittest

from sflib import SpiderFoot
from spiderfoot import search
from spiderfoot.search import GoogleSearch
from test.live.conftest import UA, live_fetch, live_key

API = GoogleSearch.endpoint
CX = os.environ.get('SF_KEY_GOOGLE_CX') or GoogleSearch.DEFAULT_CSE_ID


def google(key: str) -> GoogleSearch:
    """A GoogleSearch going through a real SpiderFoot.fetchUrl."""
    sf = SpiderFoot({'_debug': False, '_useragent': UA, '_fetchtimeout': 20, '_socks1type': '', '__logging': False})
    return GoogleSearch(sf, api_key=key, cse_id=CX, timeout=20, useragent=UA)


class TestLiveGoogleSearch(unittest.TestCase):
    """sfp_googlesearch searches through spiderfoot.search.GoogleSearch (the Custom Search JSON API).

    Keyed tests read SF_KEY_GOOGLE, and SF_KEY_GOOGLE_CX for the engine
    (default: the public SpiderFoot engine, which searches the whole web).
    Google closed the API to new customers and discontinues it on
    2027-01-01; once that happens the unkeyed tests here start failing.
    """

    def test_bad_key_is_reported_as_auth(self):
        res = google('invalid').search('site:spiderfoot.net')
        self.assertEqual(search.AUTH, res.status)
        self.assertEqual('400', res.code)
        self.assertTrue(res.error.startswith('HTTP 400, API_KEY_INVALID: '), res.error)

    def test_error_envelope(self):
        res = live_fetch(f'{API}?q=site%3Aspiderfoot.net&cx={CX}&key=invalid')
        self.assertEqual('400', res['code'])
        error = json.loads(res['content'])['error']
        self.assertEqual('INVALID_ARGUMENT', error['status'])
        self.assertEqual('API_KEY_INVALID', error['details'][0]['reason'])
        self.assertEqual('customsearch.googleapis.com', error['details'][0]['metadata']['service'])

    def test_missing_key_is_reported_as_auth(self):
        res = live_fetch(f'{API}?q=site%3Aspiderfoot.net&cx={CX}')
        self.assertEqual('403', res['code'])
        self.assertEqual('PERMISSION_DENIED', json.loads(res['content'])['error']['status'])
        self.assertEqual(search.AUTH, google('unused')._parse(res)['status'])

    def test_site_search_shape(self):
        res = google(live_key('GOOGLE')).search('site:spiderfoot.net')
        self.assertTrue(res.ok, res.error)
        self.assertTrue(res.items, 'no items: is the engine limited to "Sites to search"?')
        for item in res.items:
            self.assertTrue(item.url.startswith('http'))
            self.assertIn('spiderfoot.net', item.url)
            self.assertTrue(item.title)

    def test_paging(self):
        res = google(live_key('GOOGLE')).search('spiderfoot osint', max_results=15)
        self.assertTrue(res.ok, res.error)
        self.assertEqual(2, res.requests)
        self.assertGreater(len(res.items), 10)
        self.assertLessEqual(len(res.items), 15)
