import json
import time
import unittest

from modules.sfp_trongrid import TOKENS
from test.live.conftest import live_fetch

API = 'https://api.trongrid.io/v1/accounts/'
# The account of Tether's USDT TRC-20 contract, which holds TRX and tokens sent to it by mistake
USDT = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'


class TestLiveTronGrid(unittest.TestCase):
    """TronGrid still serves the account shape sfp_trongrid parses, without a key."""

    def test_account_shape(self):
        res = live_fetch(API + USDT)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIs(True, data['success'])
        account = data['data'][0]
        # 41 and the hex of the base58 address
        self.assertEqual('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', account['address'])
        self.assertIsInstance(account['balance'], int)
        self.assertEqual('TetherToken', bytes.fromhex(account['account_name']).decode())
        held = {k: v for entry in account['trc20'] for k, v in entry.items()}
        self.assertTrue(held[USDT].isdigit())

    def test_unknown_and_invalid_addresses(self):
        # made by an independent Base58Check encoder; it has never received TRX
        res = live_fetch(API + 'TP6GUW2NzpKnywxFMZKEB3Qc6mZ5wWj4AH')
        self.assertEqual('200', res['code'])
        self.assertEqual([], json.loads(res['content'])['data'])
        time.sleep(1)

        res = live_fetch(API + 'notanaddress')
        self.assertEqual('400', res['code'])
        self.assertIs(False, json.loads(res['content'])['success'])

    def call(self, contract, selector):
        """The ABI-encoded answer of a contract's constant function, as hex."""
        body = json.dumps({'owner_address': 'T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb', 'contract_address': contract,
                           'function_selector': selector, 'visible': True})
        res = live_fetch('https://api.trongrid.io/wallet/triggerconstantcontract', postData=body,
                         headers={'Content-Type': 'application/json'})
        self.assertEqual('200', res['code'])
        time.sleep(1)
        return json.loads(res['content'])['constant_result'][0]

    def test_token_symbols_and_decimals(self):
        # What the token contracts themselves return for symbol() and decimals(); the
        # first USDD contract's symbol is USDD too, and is reported as "USDD (old)"
        for contract, (symbol, decimals) in TOKENS.items():
            with self.subTest(symbol=symbol):
                # an ABI-encoded string: offset, length, then the bytes
                self.assertEqual(symbol.removesuffix(' (old)'),
                                 bytes.fromhex(self.call(contract, 'symbol()'))[64:].rstrip(b'\0').decode())
                self.assertEqual(decimals, int(self.call(contract, 'decimals()'), 16))

    def test_usdd_is_the_contract_with_most_of_the_supply(self):
        # On 2026-12-01 the current contract had about 1,164 million USDD and the first one 7.1 million.
        # A new migration shows up here as the contract reported as USDD falling behind.
        supply = {symbol: int(self.call(contract, 'totalSupply()'), 16) for contract, (symbol, _) in TOKENS.items()
                  if symbol.startswith('USDD')}
        self.assertGreater(supply['USDD'], 10 * supply['USDD (old)'])
