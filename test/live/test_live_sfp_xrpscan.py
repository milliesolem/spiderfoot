import json
import time
import unittest

from test.live.conftest import live_fetch

API = 'https://api.xrpscan.com/api/v1/account/'
# a Binance deposit account, which Poloniex activated
BINANCE = 'rEb8TK3gBgk5auZkwc6sHnwrGVJH8DuaLh'


class TestLiveXrpscan(unittest.TestCase):
    """XRPSCAN still serves the account shape sfp_xrpscan parses, without a key."""

    def test_account_shape(self):
        res = live_fetch(API + BINANCE)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual(BINANCE, data['Account'])
        self.assertTrue(data['Balance'].isdigit())
        self.assertEqual('Binance', data['accountName']['name'])
        self.assertEqual('Poloniex', data['parentName']['name'])

    def test_unfunded_and_invalid_addresses(self):
        # made by an independent encoder; never funded
        res = live_fetch(API + 'rDgFMksSexnTiLeqmKbv6W9NcLCmRGfnQm')
        self.assertEqual('200', res['code'])
        self.assertEqual('actNotFound', json.loads(res['content'])['error']['error'])
        time.sleep(1)

        res = live_fetch(API + 'notanaddress')
        self.assertEqual('404', res['code'])
