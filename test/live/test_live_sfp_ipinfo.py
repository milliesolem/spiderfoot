import json
import os
import unittest

from test.live.conftest import live_fetch


class TestLiveIpinfo(unittest.TestCase):
    """ipinfo.io's legacy /<ip>/json endpoint still serves what sfp_ipinfo parses."""

    def test_unknown_token_is_rejected_with_403(self):
        res = live_fetch('https://ipinfo.io/8.8.8.8/json', headers={'Authorization': 'Bearer invalidtoken'})
        self.assertEqual('403', res['code'])
        self.assertIn('error', json.loads(res['content']))

    def test_lookup_shape(self):
        # A token (SF_KEY_IPINFO) raises the quota; the schema is the same without one.
        token = os.environ.get('SF_KEY_IPINFO')
        headers = {'Authorization': f'Bearer {token}'} if token else {}
        res = live_fetch('https://ipinfo.io/8.8.8.8/json', headers=headers)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ('city', 'region', 'country', 'loc'):
            self.assertIn(field, data)
        self.assertRegex(data['loc'], r'^-?\d+(\.\d+)?,-?\d+(\.\d+)?$')

    def test_bogon_shape(self):
        res = live_fetch('https://ipinfo.io/10.0.0.1/json')
        self.assertEqual('200', res['code'])
        self.assertIs(True, json.loads(res['content'])['bogon'])
