import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://host.io/api/full'


class TestLiveHostio(unittest.TestCase):
    """The Host.io full endpoint still exists and returns the sections sfp_hostio reads."""

    def test_bad_token_is_json_403(self):
        res = live_fetch(f'{API}/example.com', headers={'Authorization': 'Bearer invalid'}, useragent='SpiderFoot')
        self.assertEqual('403', res['code'])
        self.assertIn('error', json.loads(res['content']))

    def test_missing_token_is_json_400(self):
        res = live_fetch(f'{API}/example.com', useragent='SpiderFoot')
        self.assertEqual('400', res['code'])
        self.assertIn('error', json.loads(res['content']))

    def test_full_shape(self):
        key = live_key('HOSTIO')
        res = live_fetch(f'{API}/google.com', headers={'Authorization': f'Bearer {key}'}, useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for section in ('ipinfo', 'web', 'related'):
            self.assertIn(section, data)
        ipinfo = next(iter(data['ipinfo'].values()))
        for field in ('city', 'region', 'country', 'loc'):
            self.assertIn(field, ipinfo)
