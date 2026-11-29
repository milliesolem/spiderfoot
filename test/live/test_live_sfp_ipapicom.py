import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://api.ipapi.com/api'


class TestLiveIpapiCom(unittest.TestCase):
    """ipapi.com (APILayer) still serves what sfp_ipapicom parses."""

    def test_endpoint_rejects_a_bad_key_with_the_documented_error_shape(self):
        res = live_fetch(f'{API}/8.8.8.8?access_key=invalid')
        self.assertEqual('401', res['code'])
        data = json.loads(res['content'])
        self.assertIs(False, data['success'])
        self.assertEqual(101, data['error']['code'])

    def test_standard_lookup_shape(self):
        key = live_key('IPAPICOM')
        res = live_fetch(f'{API}/8.8.8.8?access_key={key}')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ('country_name', 'country_code', 'region_name', 'region_code', 'city', 'latitude', 'longitude'):
            self.assertIn(field, data)
