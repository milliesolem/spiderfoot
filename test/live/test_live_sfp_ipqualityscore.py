import json
import unittest

from test.live.conftest import live_fetch, live_key

BASE = 'https://www.ipqualityscore.com/api/json'


class TestLiveIpqualityscore(unittest.TestCase):
    """IPQualityScore JSON APIs, as parsed by sfp_ipqualityscore."""

    def test_endpoints_answer_success_false_for_invalid_key(self):
        for path in ['ip/invalidkey/8.8.8.8', 'email/invalidkey/noreply@example.com', 'phone/invalidkey/18007132618']:
            with self.subTest(path=path):
                res = live_fetch(f'{BASE}/{path}?strictness=0')
                self.assertEqual('200', res['code'])
                data = json.loads(res['content'])
                self.assertIs(False, data['success'])
                self.assertIn('key', data['message'].lower())

    def test_ip_lookup_returns_documented_fields(self):
        key = live_key('IPQUALITYSCORE')
        res = live_fetch(f'{BASE}/ip/{key}/8.8.8.8?strictness=0')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertTrue(data['success'])
        for field in ['fraud_score', 'recent_abuse', 'bot_status', 'city', 'region', 'country_code']:
            self.assertIn(field, data)
