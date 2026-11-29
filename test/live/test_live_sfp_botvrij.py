import email.utils
import unittest
from datetime import datetime, timedelta, timezone

from test.live.conftest import live_fetch

LIST = 'https://www.botvrij.eu/data/ioclist.{}'


class TestLiveBotvrij(unittest.TestCase):
    """botvrij.eu ioclist.<type> files keep the "value # type - source" line format."""

    def test_ioclists_shape(self):
        for name, pattern in [('domain', r'^[a-z0-9.-]+\.[a-z0-9-]+$'), ('hostname', r'^[a-z0-9.-]+\.[a-z0-9-]+$'),
                              ('ip-dst', r'^\d{1,3}(\.\d{1,3}){3}$'), ('ip-src', r'^\d{1,3}(\.\d{1,3}){3}$')]:
            with self.subTest(name=name):
                res = live_fetch(LIST.format(name))
                self.assertEqual('200', res['code'])
                lines = res['content'].split('\n')
                self.assertTrue(lines[0].startswith(f'# IOClist - {name}'))
                for line in lines:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        self.assertIn(f' # {name} - ', line)
                        self.assertRegex(line.split(' #')[0].strip().lower(), pattern)

    def test_ioclist_is_maintained(self):
        res = live_fetch(LIST.format('ip-dst'))
        modified = email.utils.parsedate_to_datetime(res['headers']['last-modified'])
        # A volunteer project with irregular updates; a year of silence means it was abandoned.
        self.assertGreater(modified, datetime.now(timezone.utc) - timedelta(days=365))
