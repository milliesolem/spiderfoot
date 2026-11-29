import json
import unittest

from test.live.conftest import live_fetch


class TestLiveRobtex(unittest.TestCase):
    """The Robtex free ipquery endpoint still returns the DNS records sfp_robtex parses.

    The free API allows 10 requests per hour per address, so this makes one request.
    """

    def test_ipquery_shape(self):
        res = live_fetch('https://freeapi.robtex.com/ipquery/8.8.8.8')
        if res['code'] == '429':
            self.skipTest('robtex free API hourly limit reached')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        if data.get('status') == 'ratelimited':
            self.skipTest('robtex free API hourly limit reached')
        self.assertEqual('ok', data['status'])
        self.assertEqual('8.8.8.0/24', data['bgproute'])
        records = (data.get('act') or []) + (data.get('pas') or [])
        self.assertTrue(records)
        self.assertIn('o', records[0])
