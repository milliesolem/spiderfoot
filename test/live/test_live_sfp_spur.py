import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://api.spur.us/v2/context'


class TestLiveSpur(unittest.TestCase):
    """The spur.us Context API v2 still answers where and how sfp_spur expects."""

    def test_bad_token_gets_json_401(self):
        res = live_fetch(f'{API}/8.8.8.8', headers={'Accept': 'application/json', 'Token': 'invalid'})
        self.assertEqual('401', res['code'])
        data = json.loads(res['content'])
        self.assertEqual(401, data['code'])

    def test_context_shape(self):
        token = live_key('SPUR')
        res = live_fetch(f'{API}/8.8.8.8', headers={'Accept': 'application/json', 'Token': token})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('8.8.8.8', data['ip'])
        self.assertIn('organization', data['as'])
        self.assertIn('country', data['location'])
