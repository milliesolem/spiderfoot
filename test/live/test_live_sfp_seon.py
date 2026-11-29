import json
import unittest

from test.live.conftest import live_fetch, live_key

BASE = 'https://api.seon.io/SeonRestService'


class TestLiveSeon(unittest.TestCase):
    """SEON IP API v1, Email API v3 and Phone API v2, as used by sfp_seon.query().

    Without a key every current endpoint answers HTTP 401 with
    {"success": false, "error": {"code": "1004", ...}, "data": {}}; an unknown
    path gets the API gateway's 403 "Missing Authentication Token" instead,
    so the 401 shape proves the endpoint still exists.
    """

    def assertInvalidKeyShape(self, res):
        self.assertEqual('401', res['code'])
        body = json.loads(res['content'])
        self.assertIs(False, body['success'])
        self.assertEqual('1004', body['error']['code'])

    def test_ip_api_v1_exists(self):
        res = live_fetch(f'{BASE}/ip-api/v1/1.1.1.1', headers={'X-API-KEY': 'invalid', 'Accept': 'application/json'})
        self.assertInvalidKeyShape(res)

    def test_email_api_v3_exists(self):
        res = live_fetch(f'{BASE}/email-api/v3', postData=json.dumps({'email': 'test@example.com'}),
                         headers={'X-API-KEY': 'invalid', 'Content-Type': 'application/json'})
        self.assertInvalidKeyShape(res)

    def test_phone_api_v2_exists(self):
        res = live_fetch(f'{BASE}/phone-api/v2', postData=json.dumps({'phone': '12025550199'}),
                         headers={'X-API-KEY': 'invalid', 'Content-Type': 'application/json'})
        self.assertInvalidKeyShape(res)

    def test_ip_api_v1_response_shape(self):
        key = live_key('SEON')
        res = live_fetch(f'{BASE}/ip-api/v1/1.1.1.1', headers={'X-API-KEY': key, 'Accept': 'application/json'})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])['data']
        for field in ['score', 'country', 'city', 'latitude', 'longitude', 'open_ports', 'tor', 'vpn', 'web_proxy', 'public_proxy']:
            self.assertIn(field, data)
