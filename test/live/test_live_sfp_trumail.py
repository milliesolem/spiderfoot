import json
import unittest

from test.live.conftest import live_fetch, live_key

URL = 'https://api.emailable.com/v1/verify?email=test%40example.com'


class TestLiveTrumail(unittest.TestCase):
    """Emailable /v1/verify (Trumail's successor), as used by sfp_trumail.queryEmailAddr().

    Without a key the API answers 401, with a bogus key 403, both with a JSON
    {"message": ...}; unknown paths get a 404.
    """

    def test_verify_requires_key(self):
        res = live_fetch(URL)
        self.assertEqual('401', res['code'])
        self.assertIn('message', json.loads(res['content']))

    def test_verify_rejects_bogus_key(self):
        res = live_fetch(URL, headers={'Authorization': 'Bearer invalid'})
        self.assertEqual('403', res['code'])
        self.assertIn('message', json.loads(res['content']))

    def test_verify_response_shape(self):
        key = live_key('EMAILABLE')
        res = live_fetch(URL, headers={'Authorization': f'Bearer {key}'}, timeout=30)
        self.assertIn(res['code'], ['200', '249'])
        if res['code'] == '200':
            body = json.loads(res['content'])
            self.assertIn('disposable', body)
            self.assertIn(body['state'], ['deliverable', 'undeliverable', 'risky', 'unknown'])
