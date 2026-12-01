import json
import unittest

from test.live.conftest import live_fetch

API = 'https://blockchain.info/balance?active='
GENESIS = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'


class TestLiveBlockchain(unittest.TestCase):
    """blockchain.info still answers the keyless balance query sfp_blockchain parses."""

    def test_balance_shape(self):
        res = live_fetch(API + GENESIS)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn(GENESIS, data)
        self.assertIsInstance(data[GENESIS]['final_balance'], int)
        # The genesis address only ever receives coins
        self.assertGreaterEqual(data[GENESIS]['final_balance'], 5000000000)

    def test_upper_case_bech32_is_keyed_in_lower_case(self):
        bech32 = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'
        res = live_fetch(API + bech32.upper())
        self.assertEqual('200', res['code'])
        self.assertIsInstance(json.loads(res['content'])[bech32]['final_balance'], int)

    def test_invalid_address_is_a_400(self):
        res = live_fetch(API + 'notanaddress')
        self.assertEqual('400', res['code'])
        self.assertEqual('invalid address', json.loads(res['content'])['message'])

    def test_bitcoin_cash_balance_shape(self):
        # The CashAddr spec's example address, without and with its prefix
        address = 'bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a'
        res = live_fetch('https://api.blockchain.info/haskoin-store/bch/address/'
                         'qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a/balance')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual(address, data['address'])
        self.assertIsInstance(data['confirmed'], int)
        self.assertIsInstance(data['unconfirmed'], int)

    def test_bitcoin_cash_invalid_address_is_a_404(self):
        res = live_fetch('https://api.blockchain.info/haskoin-store/bch/address/notanaddress/balance')
        self.assertEqual('404', res['code'])
        self.assertEqual('not-found-or-invalid-arg', json.loads(res['content'])['error'])
