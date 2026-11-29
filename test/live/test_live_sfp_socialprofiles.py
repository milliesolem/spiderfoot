import os
import unittest

from sflib import SpiderFoot
from modules.sfp_socialprofiles import sites
from spiderfoot import search
from spiderfoot.search import GoogleSearch
from test.live.conftest import UA, live_fetch, live_key
from test.live.test_live_sfp_mojeek import mojeek
from test.live.test_live_sfp_searxng import instance

CX = os.environ.get('SF_KEY_GOOGLE_CX') or GoogleSearch.DEFAULT_CSE_ID


def google(key: str) -> GoogleSearch:
    sf = SpiderFoot({'_debug': False, '_useragent': UA, '_fetchtimeout': 20, '_socks1type': '', '__logging': False})
    return GoogleSearch(sf, api_key=key, cse_id=CX, timeout=20, useragent=UA)


class TestLiveSocialProfiles(unittest.TestCase):
    """sfp_socialprofiles searches '"<name>" site:<site>' through spiderfoot.search.

    It uses the first provider configured. Keyed tests read
    SF_KEY_SEARXNG_URL (your own SearXNG instance; see
    test_live_sfp_searxng.py), SF_KEY_MOJEEK, and SF_KEY_GOOGLE (and
    SF_KEY_GOOGLE_CX, optional). With tighten on, LinkedIn and Instagram
    profiles are confirmed from the search result's title and snippet only,
    because their pages cannot be fetched; the last two tests check that
    this is still so.
    """

    def test_bad_key_is_reported_as_auth(self):
        res = google('invalid').search('"SpiderFoot" site:linkedin.com')
        self.assertEqual(search.AUTH, res.status)
        self.assertIn('API_KEY_INVALID', res.error)

    def test_profile_search_shape(self):
        res = google(live_key('GOOGLE')).search('"SpiderFoot" site:linkedin.com')
        self.assertTrue(res.ok, res.error)
        self.assertTrue(res.items, 'no items: is the engine limited to "Sites to search"?')
        for item in res.items:
            self.assertIn('linkedin.', item.url)
            self.assertTrue(item.title)
        self.assertTrue(any(sites['LinkedIn']['profile'].match(i.url) for i in res.items), res.urls)

    def test_searxng_profile_search(self):
        res = instance().search('"SpiderFoot" site:linkedin.com')
        self.assertTrue(res.ok, res.error)
        self.assertTrue(any(sites['LinkedIn']['profile'].match(i.url) for i in res.items), res.urls)

    def test_mojeek_profile_search(self):
        res = mojeek(live_key('MOJEEK')).search('"SpiderFoot" site:linkedin.com')
        self.assertTrue(res.ok, res.error)
        self.assertTrue(all('linkedin.' in u for u in res.urls), res.urls)

    def test_linkedin_profile_pages_cannot_be_fetched(self):
        # 2026-11-29: HTTP 999 with a 1.5 KB script page.
        res = live_fetch('https://www.linkedin.com/in/williamhgates')
        self.assertEqual('999', res['code'])
        self.assertFalse(sites['LinkedIn']['fetch'])

    def test_instagram_profile_pages_redirect_to_login(self):
        # 2026-11-29: 200 at https://www.instagram.com/accounts/login/?next=...
        res = live_fetch('https://www.instagram.com/instagram/')
        self.assertIn('/accounts/login', str(res['realurl']))
        self.assertFalse(sites['Instagram']['fetch'])
