import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://developer.koodous.com/apks/?search=package%3Acom.samsung'


class TestLiveKoodous(unittest.TestCase):
    """The Koodous APK search endpoint sfp_koodous calls still exists."""

    def test_search_rejects_bad_token_with_json_401(self):
        res = live_fetch(API, headers={'Authorization': 'Token invalid'})
        self.assertEqual('401', res['code'])
        self.assertIn('detail', json.loads(res['content']))

    def test_search_shape(self):
        key = live_key('KOODOUS')
        res = live_fetch(API, headers={'Authorization': f'Token {key}'})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('next', data)
        self.assertTrue(data['results'])
        for field in ('package_name', 'app', 'version', 'sha256'):
            self.assertIn(field, data['results'][0])
