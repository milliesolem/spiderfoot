import json
import unittest

from test.live.conftest import live_fetch

API = 'https://api.greynoise.io/v3/community/'


class TestLiveGreynoiseCommunity(unittest.TestCase):
    """The keyless GreyNoise Community API that sfp_greynoise_community calls keeps its shape.

    Unauthenticated callers get only a few lookups a day, so a 429 skips the test.
    """

    def fetch(self, ip):
        res = live_fetch(API + ip, headers={'Accept': 'application/json'})
        if res['code'] == '429':
            self.skipTest('GreyNoise Community API daily limit reached')
        return res

    def test_noise_ip_shape(self):
        # A long-lived Tor exit relay that scans the internet.
        res = self.fetch('185.220.101.1')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertTrue(data['noise'])
        for field in ('ip', 'classification', 'name', 'last_seen'):
            self.assertIn(field, data)

    def test_unseen_ip_is_a_json_404(self):
        res = self.fetch('192.0.2.1')
        self.assertEqual('404', res['code'])
        data = json.loads(res['content'])
        self.assertFalse(data['noise'])
        self.assertIn('message', data)
