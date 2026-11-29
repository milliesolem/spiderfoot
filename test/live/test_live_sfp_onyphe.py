import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://www.onyphe.io/api/v2/simple'


class TestLiveOnyphe(unittest.TestCase):
    """The ONYPHE Simple API v2 still answers in the envelope sfp_onyphe parses."""

    def test_bad_key_gets_json_error_envelope(self):
        res = live_fetch(f'{API}/geoloc/8.8.8.8?page=1', headers={
            'Content-Type': 'application/json', 'Authorization': 'bearer invalidkey'})
        self.assertEqual('400', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('nok', data['status'])
        self.assertIn('api key', data['text'].lower())

    def test_categories_with_key(self):
        key = live_key('ONYPHE')
        for category in ('geoloc', 'pastries', 'threatlist', 'vulnscan'):
            with self.subTest(category=category):
                res = live_fetch(f'{API}/{category}/8.8.8.8?page=1', headers={
                    'Content-Type': 'application/json', 'Authorization': f'bearer {key}'})
                self.assertEqual('200', res['code'])
                data = json.loads(res['content'])
                self.assertEqual('ok', data['status'])
                for field in ('results', 'page', 'max_page'):
                    self.assertIn(field, data)
                if category == 'geoloc':
                    self.assertTrue(data['results'])
                    for field in ('@timestamp', 'country', 'location'):
                        self.assertIn(field, data['results'][0])
