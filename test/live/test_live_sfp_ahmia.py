import re
import unittest
import urllib.parse

from modules.sfp_ahmia import sfp_ahmia
from sflib import SpiderFoot
from test.live.conftest import live_fetch


class TestLiveAhmia(unittest.TestCase):
    """Ahmia's search form token and result links, as sfp_ahmia reads them."""

    def token(self):
        res = live_fetch('https://ahmia.fi/')
        self.assertEqual('200', res['code'])
        module = sfp_ahmia()
        module.setup(SpiderFoot({}), {})
        token = module.parseSearchToken(res['content'])
        self.assertTrue(token, 'no hidden field in the search form')
        return token

    def test_search_with_form_token_returns_onion_links(self):
        params = urllib.parse.urlencode({'q': 'example.com', **self.token()})
        res = live_fetch(f'https://ahmia.fi/search/?{params}')
        self.assertEqual('200', res['code'])
        self.assertIn('/search/', urllib.parse.urlparse(res['realurl']).path)
        links = re.findall("redirect_url=(.[^\"]+)\"", res['content'])
        self.assertTrue(links)
        self.assertTrue(any('.onion' in link for link in links))

    def test_search_without_token_goes_back_to_the_front_page(self):
        res = live_fetch('https://ahmia.fi/search/?q=example.com')
        self.assertEqual('/', urllib.parse.urlparse(res['realurl']).path)
