import email.utils
import unittest
from datetime import datetime, timedelta, timezone

from test.live.conftest import live_fetch

LIST = 'https://lists.blocklist.de/lists/all.txt'


class TestLiveBlocklistde(unittest.TestCase):
    """blocklist.de still serves one IPv4/IPv6 address per line, refreshed daily."""

    def test_all_list_shape(self):
        res = live_fetch(LIST)
        self.assertEqual('200', res['code'])
        lines = [line.strip() for line in res['content'].split('\n') if line.strip()]
        self.assertGreater(len(lines), 1000)
        self.assertRegex(lines[0], r'^[0-9a-fA-F:.]+$')
        self.assertTrue(any(':' in line for line in lines), 'no IPv6 entries any more')

    def test_list_is_fresh(self):
        res = live_fetch(LIST)
        modified = email.utils.parsedate_to_datetime(res['headers']['last-modified'])
        self.assertGreater(modified, datetime.now(timezone.utc) - timedelta(days=7))
