import unittest

from modules.sfp_spider import sfp_spider
from spiderfoot import SpiderFootHelpers
from test.live.conftest import live_fetch


class TestLiveSpider(unittest.TestCase):
    """Real pages still yield the links sfp_spider follows; the offline fixtures were cut from these."""

    def test_iana_home_page_links(self):
        res = live_fetch('https://www.iana.org/')
        self.assertEqual('200', res['code'])
        self.assertTrue(res['headers']['content-type'].startswith('text/html'))
        links = SpiderFootHelpers.extractLinksFromHtml('https://www.iana.org', res['content'], ['iana.org'])
        for link in ('https://www.iana.org/about', 'https://www.iana.org/domains', 'https://www.icann.org/'):
            self.assertIn(link, links)

    def test_robots_txt_rules(self):
        res = live_fetch('https://www.rfc-editor.org/robots.txt')
        self.assertEqual('200', res['code'])
        self.assertIn('/rfc/authors/', SpiderFootHelpers.extractUrlsFromRobotsTxt(res['content']))

    def test_set_cookie_header_is_lower_cased(self):
        # sfp_spider reads 'set-cookie': fetchUrl lower-cases header names
        res = live_fetch('https://www.rfc-editor.org/info/rfc9309/')
        self.assertEqual('200', res['code'])
        self.assertEqual([], [k for k in res['headers'] if k != k.lower()])
        # Cloudflare's __cf_bm cookie is set on most, not necessarily all, responses
        if 'set-cookie' in res['headers']:
            self.assertTrue(sfp_spider.parseSetCookie(res['headers']['set-cookie']))
