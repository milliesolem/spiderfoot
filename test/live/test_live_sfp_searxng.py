import json
import os
import unittest
import urllib.parse

from sflib import SpiderFoot
from spiderfoot import search
from spiderfoot.search import SearXNG
from test.live.conftest import UA, live_fetch, live_key


def instance() -> SearXNG:
    """A SearXNG provider for the operator's instance, going through a real SpiderFoot.fetchUrl."""
    sf = SpiderFoot({'_debug': False, '_useragent': UA, '_fetchtimeout': 20, '_socks1type': '', '__logging': False})
    return SearXNG(
        sf,
        base_url=live_key('SEARXNG_URL'),
        engines=os.environ.get('SF_SEARXNG_ENGINES', ''),
        auth_header=os.environ.get('SF_KEY_SEARXNG_AUTH_HEADER', ''),
        username=os.environ.get('SF_KEY_SEARXNG_USERNAME', ''),
        password=os.environ.get('SF_KEY_SEARXNG_PASSWORD', ''),
        timeout=20,
        useragent=UA,
    )


class TestLiveSearXNG(unittest.TestCase):
    """sfp_searxng (and the SearXNG choice of sfp_socialprofiles and sfp_pastebin) against your own instance.

    Every test reads SF_KEY_SEARXNG_URL, the base URL of an instance you run
    with json in search.formats and SpiderFoot's address in pass_ip (or the
    limiter off), and skips without it. Optional: SF_SEARXNG_ENGINES (the
    engines to ask, comma-separated; not a secret, so it has no SF_KEY_
    prefix and CI takes it from a repository variable), and
    SF_KEY_SEARXNG_AUTH_HEADER ('Name: value'), SF_KEY_SEARXNG_USERNAME and
    SF_KEY_SEARXNG_PASSWORD for a proxy in front of it. Public instances are
    never used: most disable format=json, and the limiter they run allows
    4 API requests an hour per address.
    """

    def raw(self, **params) -> dict:
        provider = instance()
        query = urllib.parse.urlencode({'q': 'site:spiderfoot.net', 'format': 'json', **params})
        return live_fetch(f'{provider.base_url}/search?{query}', headers=provider._headers())

    def test_json_reply_shape(self):
        # searx/webutils.py get_json_response()
        res = self.raw(pageno=1)
        self.assertEqual('200', res['code'], 'is json in search.formats, and is SpiderFoot in pass_ip?')
        data = json.loads(res['content'])
        for key in ['query', 'results', 'answers', 'corrections', 'infoboxes', 'suggestions', 'unresponsive_engines']:
            self.assertIn(key, data)
        self.assertEqual('site:spiderfoot.net', data['query'])
        for result in data['results']:
            self.assertIn('url', result)
            self.assertIn('title', result)
            self.assertIn('content', result)
            self.assertIn('engines', result)
        for entry in data['unresponsive_engines']:
            self.assertEqual(2, len(entry))

    def test_bad_parameter_error_envelope(self):
        # searx/webapp.py index_error() with SearxParameterException
        res = self.raw(pageno='abc')
        self.assertEqual('400', res['code'])
        self.assertEqual({'error': 'Invalid value abc for parameter pageno'}, json.loads(res['content']))

    def test_site_search(self):
        res = instance().search('site:spiderfoot.net')
        self.assertTrue(res.ok, res.error)
        self.assertTrue(res.items, f'no results; engines that failed: {res.warnings}')
        self.assertTrue(any('spiderfoot.net' in i.url for i in res.items), res.urls)
        for item in res.items:
            self.assertTrue(item.url.startswith('http'))

    def test_paging(self):
        res = instance().search('spiderfoot osint', max_results=30)
        self.assertIn(res.status, (search.OK, search.UNAVAILABLE), res.error)
        self.assertLessEqual(len(res.items), 30)
        self.assertLessEqual(res.requests, SearXNG.max_pages)
