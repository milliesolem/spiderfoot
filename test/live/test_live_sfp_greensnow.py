import email.utils
import unittest
from datetime import datetime, timedelta, timezone

from test.live.conftest import live_fetch

LIST = 'https://blocklist.greensnow.co/greensnow.txt'


class TestLiveGreensnow(unittest.TestCase):
    """GreenSnow still serves one IPv4 address per line, refreshed continuously."""

    def test_list_shape(self):
        res = live_fetch(LIST)
        self.assertEqual('200', res['code'])
        lines = [line.strip() for line in res['content'].split('\n') if line.strip()]
        self.assertGreater(len(lines), 100)
        for line in lines:
            self.assertRegex(line, r'^\d{1,3}(\.\d{1,3}){3}$')

    def test_list_is_fresh(self):
        res = live_fetch(LIST)
        modified = email.utils.parsedate_to_datetime(res['headers']['last-modified'])
        self.assertGreater(modified, datetime.now(timezone.utc) - timedelta(days=7))
