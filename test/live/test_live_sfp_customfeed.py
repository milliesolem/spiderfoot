import unittest

from modules.sfp_customfeed import sfp_customfeed
from sflib import SpiderFoot
from test.live.conftest import live_fetch

DROP = 'https://www.spamhaus.org/drop/drop.txt'
HOSTS = 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts'
URLS = 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt'


def parse(content):
    module = sfp_customfeed()
    module.setup(SpiderFoot({'_debug': False, '__logging': False}), {})
    return module.parseFeed(content)


class TestLiveCustomfeed(unittest.TestCase):
    """sfp_customfeed reads a user-supplied URL; check its parser against widely used public feed formats."""

    def test_spamhaus_drop_parses_cleanly(self):
        # one "CIDR ; SBL id" per line with ';' comment headers
        res = live_fetch(DROP)
        self.assertEqual('200', res['code'])

        feed = parse(res['content'])

        self.assertGreater(len(feed['networks']), 100)
        self.assertEqual(set(), feed['hosts'], 'DROP lines were not recognised as netblocks')
        self.assertEqual(set(), feed['asns'])

    def test_hosts_file_parses_to_names(self):
        # "0.0.0.0 name" lines after a '#' header; only the first 64 KB of the ~4 MB file is fetched
        res = live_fetch(HOSTS, headers={'Range': 'bytes=0-65535'})
        self.assertIn(res['code'], ('200', '206'))

        content = res['content'].rsplit('\n', 1)[0]  # drop the line the range cut in half
        feed = parse(content)

        self.assertGreater(len(feed['hosts']), 500)
        self.assertEqual(set(), feed['ips'], 'sinkhole addresses were taken as entries')
        self.assertTrue(all('.' in host and ' ' not in host for host in feed['hosts']))

    def test_url_list_parses_to_hosts(self):
        res = live_fetch(URLS)
        self.assertEqual('200', res['code'])

        feed = parse(res['content'])

        self.assertGreater(len(feed['hosts']) + len(feed['ips']), 50)
        self.assertEqual([], feed['networks'], 'URL lines were taken as netblocks')
        self.assertTrue(all('/' not in host and ':' not in host for host in feed['hosts']))
