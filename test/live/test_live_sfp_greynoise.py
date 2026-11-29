import json
import unittest

from test.live.conftest import live_fetch, live_key

IP = 'https://api.greynoise.io/v3/ip/185.220.101.1'


class TestLiveGreynoise(unittest.TestCase):
    """The GreyNoise v3 IP lookup and GNQL endpoints sfp_greynoise calls still exist."""

    def test_v3_endpoints_reject_bad_key_with_json_401(self):
        for url in (IP, 'https://api.greynoise.io/v3/gnql?query=ip%3A185.220.101.0%2F30&size=10'):
            with self.subTest(url=url):
                res = live_fetch(url, headers={'key': 'invalid', 'Accept': 'application/json'})
                self.assertEqual('401', res['code'])
                self.assertIn('message', json.loads(res['content']))

    def test_ip_lookup_shape(self):
        key = live_key('GREYNOISE')
        res = live_fetch(IP, headers={'key': key, 'Accept': 'application/json'})
        self.assertIn(res['code'], ['200', '206'])
        data = json.loads(res['content'])
        isi = data['internet_scanner_intelligence']
        for field in ('found', 'classification', 'last_seen', 'metadata', 'tags'):
            self.assertIn(field, isi)
