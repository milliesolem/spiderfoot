import json
import unittest

from test.live.conftest import live_fetch, live_key

BASE = 'https://zonecruncher.com/api/v1'


class TestLiveZetalytics(unittest.TestCase):
    """Zetalytics (ZoneCruncher) API v1, as parsed by sfp_zetalytics."""

    def test_endpoints_answer_401_json_without_valid_token(self):
        for path in ['subdomains', 'hostname', 'email_domain', 'email_address']:
            with self.subTest(path=path):
                res = live_fetch(f'{BASE}/{path}?q=spiderfoot.net&token=invalid')
                self.assertEqual('401', res['code'])
                self.assertIn('error', json.loads(res['content']))

    def test_subdomains_returns_results_with_qname(self):
        key = live_key('ZETALYTICS')
        res = live_fetch(f'{BASE}/subdomains?q=spiderfoot.net&token={key}')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIsInstance(data.get('results'), list)
        for r in data['results']:
            self.assertIn('qname', r)
