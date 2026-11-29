import json
import unittest

from test.live.conftest import live_fetch, live_key


class TestLiveFocsec(unittest.TestCase):
    """Focsec IP API, as parsed by sfp_focsec."""

    def test_ip_endpoint_answers_401_json_for_invalid_key(self):
        res = live_fetch('https://api.focsec.com/v1/ip/8.8.8.8', headers={'Authorization': 'invalid'})
        self.assertEqual('401', res['code'])
        self.assertEqual('API key is invalid', json.loads(res['content'])['error'])

    def test_ip_lookup_returns_documented_flags(self):
        key = live_key('FOCSEC')
        res = live_fetch('https://api.focsec.com/v1/ip/8.8.8.8', headers={'Authorization': key})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ['is_bot', 'is_tor', 'is_vpn', 'is_proxy', 'city', 'country']:
            self.assertIn(field, data)
