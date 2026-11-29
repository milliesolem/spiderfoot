import base64
import json
import unittest

from test.live.conftest import live_fetch, live_key


class TestLiveFraudguard(unittest.TestCase):
    """FraudGuard ACE v1 IP reputation, as parsed by sfp_fraudguard."""

    def test_ip_endpoint_answers_401_json_without_credentials(self):
        auth = base64.b64encode(b'invalid:invalid').decode()
        res = live_fetch('https://api.fraudguard.io/ip/8.8.8.8', headers={'Authorization': f'Basic {auth}'})
        self.assertEqual('401', res['code'])
        self.assertEqual('authentication_required', json.loads(res['content'])['error']['code'])

    def test_ip_lookup_returns_v1_reputation_fields(self):
        user = live_key('FRAUDGUARD_USER')
        password = live_key('FRAUDGUARD_PASSWORD')
        auth = base64.b64encode(f'{user}:{password}'.encode()).decode()
        res = live_fetch('https://api.fraudguard.io/ip/8.8.8.8', headers={'Authorization': f'Basic {auth}'})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ['country', 'state', 'city', 'discover_date', 'threat', 'risk_level']:
            self.assertIn(field, data)
