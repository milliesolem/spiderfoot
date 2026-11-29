import base64
import json
import unittest

from test.live.conftest import live_fetch, live_key

BASE = 'https://www.circl.lu'


class TestLiveCirclLu(unittest.TestCase):
    """CIRCL Passive DNS / Passive SSL still serve what sfp_circllu parses.

    Without partner credentials only the authentication challenge can be
    checked; set SF_KEY_CIRCLLU_LOGIN and SF_KEY_CIRCLLU_PASSWORD for the rest.
    """

    def auth(self):
        login, password = live_key('CIRCLLU_LOGIN'), live_key('CIRCLLU_PASSWORD')
        return {'Authorization': 'Basic ' + base64.b64encode(f'{login}:{password}'.encode()).decode()}

    def test_endpoints_still_ask_for_basic_auth(self):
        for path, realm in (('/pdns/query/circl.lu', 'Passive DNS'), ('/v2pssl/query/185.194.93.63', 'Passive SSL')):
            with self.subTest(path=path):
                res = live_fetch(BASE + path, headers={'Authorization': 'Basic eDp5'})
                self.assertEqual('401', res['code'])
                self.assertIn(realm, res['headers'].get('www-authenticate', ''))

    def test_pdns_ndjson_shape(self):
        res = live_fetch(f'{BASE}/pdns/query/circl.lu', headers=self.auth(), timeout=30)
        self.assertEqual('200', res['code'])
        lines = [json.loads(line) for line in res['content'].splitlines() if line.strip()]
        self.assertTrue(lines)
        for key in ('rrtype', 'rrname', 'rdata', 'time_last'):
            self.assertIn(key, lines[0])

    def test_pssl_shape(self):
        res = live_fetch(f'{BASE}/v2pssl/query/185.194.93.63', headers=self.auth(), timeout=30)
        self.assertEqual('200', res['code'])
        for info in json.loads(res['content']).values():
            self.assertIn('subjects', info)
            for subject in info['subjects'].values():
                self.assertIsInstance(subject['values'], list)
