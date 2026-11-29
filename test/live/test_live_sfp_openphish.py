import unittest
import urllib.parse

from test.live.conftest import live_fetch

FEED = 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt'


class TestLiveOpenphish(unittest.TestCase):
    """The OpenPhish Community Feed is still one phishing URL per line on GitHub."""

    def test_feed_shape(self):
        res = live_fetch(FEED)
        self.assertEqual('200', res['code'])
        lines = [line.strip() for line in res['content'].split('\n') if line.strip()]
        self.assertGreater(len(lines), 50)
        self.assertTrue(all(line.startswith('http') for line in lines))
        self.assertTrue(all(urllib.parse.urlsplit(line).hostname for line in lines))

    def test_old_feed_url_redirects_to_github(self):
        res = live_fetch('https://openphish.com/feed.txt')
        self.assertEqual('200', res['code'])
        self.assertEqual(FEED, res['realurl'])
