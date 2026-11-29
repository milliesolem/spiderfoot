import json
import os
import unittest

from test.live.conftest import live_fetch

API = 'https://api.ipregistry.co'


class TestLiveIpregistry(unittest.TestCase):
    """ipregistry still serves what sfp_ipregistry parses.

    Uses SF_KEY_IPREGISTRY when set, otherwise the public demo key "tryout"
    that the ipregistry documentation uses in its examples.
    """

    def fetch(self, ip, key=None):
        key = key or os.environ.get('SF_KEY_IPREGISTRY') or 'tryout'
        res = live_fetch(f'{API}/{ip}', useragent='SpiderFoot', headers={'Authorization': f'ApiKey {key}'})
        return res, json.loads(res['content'])

    def test_lookup_shape(self):
        res, data = self.fetch('8.8.8.8')
        self.assertEqual('200', res['code'])
        location = data['location']
        for field in ('city', 'postal', 'latitude', 'longitude'):
            self.assertIn(field, location)
        self.assertIn('name', location['country'])
        self.assertIn('name', location['region'])
        for flag in ('is_abuser', 'is_attacker', 'is_threat'):
            self.assertIn(flag, data['security'])

    def test_error_shape(self):
        res, data = self.fetch('8.8.8.8', key='invalid')
        self.assertEqual('403', res['code'])
        self.assertEqual('INVALID_API_KEY', data['code'])
