import base64
import json
import re
import unittest

from modules.sfp_bitcoinabuse import CHAINS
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

    def test_chain_names_are_in_the_api_definition(self):
        # The chain filter values sfp_bitcoinabuse sends are ChainKind in the OpenAPI definition
        res = live_fetch('https://chainabuse.readme.io/reference/reports-1.md')
        self.assertEqual('200', res['code'])
        enum = re.search(r'"ChainKind":\s*\{\s*"enum":\s*\[([^\]]*)\]', res['content'])
        self.assertIsNotNone(enum)
        self.assertLessEqual(set(CHAINS.values()), set(json.loads(f"[{enum.group(1)}]")))

    def test_tron_chain_with_key(self):
        # One more call of the free key's 10 a month: the chain filter of the newer chains is accepted
        key = live_key('CHAINABUSE')
        token = base64.b64encode(f'{key}:{key}'.encode()).decode()
        res = live_fetch('https://api.chainabuse.com/v0/reports?address=TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t&chain=TRON&perPage=50',
                         headers={'Accept': 'application/json', 'Authorization': f'Basic {token}'})
        self.assertEqual('200', res['code'])
        self.assertIsInstance(json.loads(res['content'])['reports'], list)
