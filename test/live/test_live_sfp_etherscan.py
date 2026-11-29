import json
import unittest

from test.live.conftest import live_fetch, live_key

ADDRESS = '0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe'
V2 = 'https://api.etherscan.io/v2/api?chainid=1&module=account&action=balance&tag=latest&address=' + ADDRESS


class TestLiveEtherscan(unittest.TestCase):
    """The Etherscan V2 balance endpoint sfp_etherscan calls is still there."""

    def test_v2_endpoint_without_key_reports_the_key_error(self):
        res = live_fetch(V2 + '&apikey=')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('0', data['status'])
        self.assertIn('api key', data['result'].lower())

    def test_balance_with_key(self):
        res = live_fetch(V2 + '&apikey=' + live_key('ETHERSCAN'))
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('1', data['status'])
        self.assertTrue(data['result'].isdigit())
