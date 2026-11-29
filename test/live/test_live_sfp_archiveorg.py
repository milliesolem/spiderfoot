import json
import unittest

from test.live.conftest import live_fetch


class TestLiveArchiveorg(unittest.TestCase):
    """Wayback Machine availability API, as parsed by sfp_archiveorg."""

    def test_archived_url_has_closest_snapshot(self):
        res = live_fetch('https://archive.org/wayback/available?url=https%3A%2F%2Fwww.spiderfoot.net%2Frobots.txt'
                         '&timestamp=20261030')
        self.assertEqual('200', res['code'])
        closest = json.loads(res['content'])['archived_snapshots']['closest']
        self.assertTrue(closest['available'])
        self.assertRegex(closest['url'], r'^https?://web\.archive\.org/web/\d{14}/')

    def test_unarchived_url_has_empty_snapshots(self):
        res = live_fetch('https://archive.org/wayback/available?url=https%3A%2F%2Fnonexistent-zz9.spiderfoot.net'
                         '%2Fsecret.zip&timestamp=20261030')
        self.assertEqual('200', res['code'])
        self.assertEqual({}, json.loads(res['content'])['archived_snapshots'])
