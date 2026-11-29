import json
import time
import unittest

from modules.sfp_voipbl import sfp_voipbl
from test.live.conftest import live_fetch


class TestLiveVoipbl(unittest.TestCase):
    """https://voipbl.org/update, as parsed by sfp_voipbl.parseBlacklist().

    The list is a "# TOTAL NETBLOCK: n" header followed by one IPv4 CIDR per
    line; /getinfo reports when it was last updated.
    """

    def test_list_shape(self):
        res = live_fetch('https://voipbl.org/update', timeout=60)
        self.assertEqual('200', res['code'])
        self.assertTrue(res['content'].startswith('# TOTAL NETBLOCK:'))
        starts, ends = sfp_voipbl().parseBlacklist(res['content'])
        self.assertGreater(len(starts), 10000)

    def test_list_is_updated(self):
        res = live_fetch('https://voipbl.org/getinfo')
        self.assertEqual('200', res['code'])
        updated = int(json.loads(res['content'])['update'])
        self.assertLess(time.time() - updated, 14 * 86400)
