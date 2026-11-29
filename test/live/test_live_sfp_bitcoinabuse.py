import base64
import json
import unittest

from test.live.conftest import live_fetch, live_key

# sfp_bitcoinabuse queries Chainabuse, which absorbed BitcoinAbuse in 2023
API = 'https://api.chainabuse.com/v0/reports?address=1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa&chain=BTC&perPage=50'


class TestLiveBitcoinAbuse(unittest.TestCase):
    """The Chainabuse reports endpoint still exists and answers in JSON."""

    def test_reports_endpoint_requires_credentials(self):
        res = live_fetch(API, headers={'Accept': 'application/json'})
        self.assertEqual('401', res['code'])
        self.assertIn('message', json.loads(res['content']))

    def test_old_bitcoinabuse_api_is_gone(self):
        res = live_fetch('https://www.bitcoinabuse.com/api/reports/check?address=1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa&api_token=x')
        self.assertEqual('404', res['code'])

    def test_reports_shape_with_key(self):
        # The free Chainabuse key allows 10 calls per month
        key = live_key('CHAINABUSE')
        token = base64.b64encode(f'{key}:{key}'.encode()).decode()
        res = live_fetch(API, headers={'Accept': 'application/json', 'Authorization': f'Basic {token}'})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIsInstance(data['reports'], list)
        self.assertIn('count', data)
