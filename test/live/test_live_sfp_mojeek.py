import json
import unittest

from sflib import SpiderFoot
from spiderfoot import search
from spiderfoot.search import MojeekSearch
from test.live.conftest import UA, live_fetch, live_key

API = MojeekSearch.endpoint


def mojeek(key: str) -> MojeekSearch:
    """A MojeekSearch going through a real SpiderFoot.fetchUrl."""
    sf = SpiderFoot({'_debug': False, '_useragent': UA, '_fetchtimeout': 20, '_socks1type': '', '__logging': False})
    return MojeekSearch(sf, api_key=key, timeout=20, useragent=UA)


class TestLiveMojeek(unittest.TestCase):
    """sfp_mojeek (and the Mojeek choice of sfp_socialprofiles and sfp_pastebin) through the Mojeek Search API.

    Keyed tests read SF_KEY_MOJEEK; storing results needs a Business or
    Enterprise plan key (Mojeek's API terms). The unkeyed tests make one
    request each with no key or a bad one.
    """

    def test_bad_key_envelope(self):
        # 2026-11-29: HTTP 200, {"response": {"status": "Access Denied: invalid key/password", "head": {...}, "results": []}}
        res = live_fetch(f'{API}?q=spiderfoot&fmt=json&api_key=invalid')
        self.assertEqual('200', res['code'])
        body = json.loads(res['content'])['response']
        self.assertEqual('Access Denied: invalid key/password', body['status'])
        self.assertEqual([], body['results'])
        self.assertEqual(search.AUTH, mojeek('unused')._parse(res)['status'])

    def test_missing_key_is_refused(self):
        # 2026-11-29: HTTP 403 with an empty body
        res = live_fetch(f'{API}?q=spiderfoot&fmt=json')
        self.assertEqual('403', res['code'])
        self.assertEqual(search.AUTH, mojeek('unused')._parse(res)['status'])

    def test_site_search_shape(self):
        res = live_fetch(f'{API}?q=site%3Aspiderfoot.net%20spiderfoot&fmt=json&api_key={live_key("MOJEEK")}')
        self.assertEqual('200', res['code'])
        body = json.loads(res['content'])['response']
        self.assertEqual('OK', body['status'])
        for key in ['query', 'start', 'return', 'results']:
            self.assertIn(key, body['head'])
        for result in body['results']:
            self.assertIn('url', result)
            self.assertIn('title', result)
            self.assertIn('desc', result)

    def test_site_search(self):
        res = mojeek(live_key('MOJEEK')).search('site:spiderfoot.net spiderfoot')
        self.assertTrue(res.ok, res.error)
        self.assertTrue(res.items)
        self.assertTrue(all('spiderfoot.net' in i.url for i in res.items), res.urls)

    def test_paging(self):
        res = mojeek(live_key('MOJEEK')).search('spiderfoot osint', max_results=15)
        self.assertTrue(res.ok, res.error)
        self.assertEqual(2, res.requests)
        self.assertGreater(len(res.items), 10)
