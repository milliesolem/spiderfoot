import os
import re
import unittest

from sflib import SpiderFoot
from spiderfoot import search
from spiderfoot.search import GoogleSearch
from test.live.conftest import UA, live_fetch, live_key
from test.live.test_live_sfp_mojeek import mojeek
from test.live.test_live_sfp_searxng import instance

CX = os.environ.get('SF_KEY_GOOGLE_CX') or GoogleSearch.DEFAULT_CSE_ID


def google(key: str) -> GoogleSearch:
    sf = SpiderFoot({'_debug': False, '_useragent': UA, '_fetchtimeout': 20, '_socks1type': '', '__logging': False})
    return GoogleSearch(sf, api_key=key, cse_id=CX, timeout=20, useragent=UA)


class TestLivePastebin(unittest.TestCase):
    """sfp_pastebin: 'site:pastebin.com "<term>"' through spiderfoot.search.GoogleSearch, then https://pastebin.com/raw/<id>.

    The search goes through whichever provider is configured. Keyed tests
    read SF_KEY_SEARXNG_URL (your own SearXNG instance; see
    test_live_sfp_searxng.py), SF_KEY_MOJEEK, and SF_KEY_GOOGLE with,
    optionally, SF_KEY_GOOGLE_CX (the Custom Search JSON API is closed to
    new customers and discontinued 2027-01-01). Each paste's raw text is
    served as 200 text/plain (404 for an unknown id).
    """

    def test_raw_paste_is_plain_text(self):
        res = live_fetch('https://pastebin.com/archive')
        self.assertEqual('200', res['code'])
        ids = re.findall(r'href="/([A-Za-z0-9]{8})\?source=archive"', res['content'])
        self.assertTrue(ids, 'no paste ids in the public archive page')

        res = live_fetch(f'https://pastebin.com/raw/{ids[-1]}')
        self.assertEqual('200', res['code'])
        self.assertTrue(res['headers']['content-type'].startswith('text/plain'))

    def test_unknown_raw_paste_is_404(self):
        res = live_fetch('https://pastebin.com/raw/zzzzzzz1')
        self.assertEqual('404', res['code'])

    def test_custom_search_bad_key_is_reported_as_auth(self):
        res = google('invalid').search('site:pastebin.com "password"')
        self.assertEqual(search.AUTH, res.status)
        self.assertEqual('400', res.code)

    def test_custom_search_pastebin_links(self):
        res = google(live_key('GOOGLE')).search('site:pastebin.com "password"')
        self.assertTrue(res.ok, res.error)
        self.assertTrue(res.items)
        self.assertTrue(any(re.match(r'^https://pastebin\.com/[A-Za-z0-9]{8}$', u) for u in res.urls), res.urls)

    def test_searxng_pastebin_links(self):
        res = instance().search('site:pastebin.com "password"')
        self.assertTrue(res.ok, res.error)
        self.assertTrue(any(re.match(r'^https://pastebin\.com/[A-Za-z0-9]{8}$', u) for u in res.urls), res.urls)

    def test_mojeek_pastebin_links(self):
        res = mojeek(live_key('MOJEEK')).search('site:pastebin.com "password"')
        self.assertTrue(res.ok, res.error)
        self.assertTrue(all('pastebin.com' in u for u in res.urls), res.urls)
