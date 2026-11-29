import unittest

from test.live.conftest import live_fetch


class TestLiveCybercrimetracker(unittest.TestCase):
    """CyberCrime-Tracker.net still serves "host[:port]/path" lines and a search page."""

    def test_all_list_shape(self):
        res = live_fetch('https://cybercrime-tracker.net/all.php')
        self.assertEqual('200', res['code'])
        lines = [line.strip() for line in res['content'].split('\n') if line.strip()]
        self.assertGreater(len(lines), 1000)
        for line in lines[:200]:
            self.assertRegex(line.split('/')[0], r'^[^\s/:]+\.[^\s/:.]+(:\d+)?$')

    def test_search_page_reachable(self):
        res = live_fetch('https://cybercrime-tracker.net/index.php?search=spiderfoot.net')
        self.assertEqual('200', res['code'])
        self.assertIn('CyberCrime', res['content'])
