import email.utils
import unittest
from datetime import datetime, timedelta, timezone

from test.live.conftest import live_fetch

LIST = 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt'


class TestLiveEmergingthreats(unittest.TestCase):
    """The Emerging Threats compromised IP list is still one IPv4 address per line."""

    def test_list_shape(self):
        res = live_fetch(LIST)
        self.assertEqual('200', res['code'])
        lines = [line.strip() for line in res['content'].split('\n') if line.strip()]
        self.assertGreater(len(lines), 50)
        for line in lines:
            self.assertRegex(line, r'^\d{1,3}(\.\d{1,3}){3}$')

    def test_list_is_fresh(self):
        res = live_fetch(LIST)
        modified = email.utils.parsedate_to_datetime(res['headers']['last-modified'])
        self.assertGreater(modified, datetime.now(timezone.utc) - timedelta(days=14))
