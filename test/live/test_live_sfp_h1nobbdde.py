import re
import unittest

from test.live.conftest import live_fetch


class TestLiveH1nobbdde(unittest.TestCase):
    """The h1.nobbd.de search page sfp_h1nobbdde scrapes still serves the parsed markup."""

    def test_search_shape(self):
        # HTTPS is not offered (TLS handshake failure); the module uses plain HTTP
        res = live_fetch('http://h1.nobbd.de/search.php?q=uber.com')
        self.assertEqual('200', res['code'])
        rows = re.findall(r'<a class="title" href="([^"]+)"[^>]*?title="([^"]*)"', res['content'])
        self.assertTrue(rows)
        link, title = rows[0]
        self.assertTrue(link.startswith('https://hackerone.com/reports/'))
        self.assertIn('uber.com', title)

    def test_no_results(self):
        res = live_fetch('http://h1.nobbd.de/search.php?q=example.com')
        self.assertEqual('200', res['code'])
        self.assertEqual('No results', res['content'].strip())
