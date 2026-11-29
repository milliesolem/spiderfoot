import json
import unittest

from test.live.conftest import live_fetch, live_key

URL = 'https://rest.textmagic.com/api/v2/lookups/447860021130'


class TestLiveTextmagic(unittest.TestCase):
    """TextMagic carrier lookup (GET /api/v2/lookups/{phone}), as used by sfp_textmagic.

    Bogus X-TM-* credentials get a JSON 401 with a "message"; a path that does
    not exist gets {"code": 404, "message": "Resource does not exist"}.
    """

    def test_lookup_endpoint_exists(self):
        res = live_fetch(URL, headers={'X-TM-Username': 'invalid', 'X-TM-Key': 'invalid'})
        self.assertEqual('401', res['code'])
        body = json.loads(res['content'])
        self.assertEqual(401, body['code'])
        self.assertTrue(body['message'])

    def test_unknown_path_is_404(self):
        res = live_fetch('https://rest.textmagic.com/api/v2/does-not-exist', headers={'X-TM-Username': 'invalid', 'X-TM-Key': 'invalid'})
        self.assertEqual('404', res['code'])

    def test_lookup_response_shape(self):
        username = live_key('TEXTMAGIC_USERNAME')
        key = live_key('TEXTMAGIC')
        res = live_fetch(URL, headers={'X-TM-Username': username, 'X-TM-Key': key})
        self.assertEqual('200', res['code'])
        body = json.loads(res['content'])
        for field in ['type', 'carrier', 'valid']:
            self.assertIn(field, body)
