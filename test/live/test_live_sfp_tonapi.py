import json
import time
import unittest

from modules.sfp_tonapi import TELEGRAM_USERNAMES, USDT_DECIMALS, USDT_JETTON
from spiderfoot import cryptocurrency
from test.live.conftest import live_fetch

API = 'https://tonapi.io/v2/'
# tether-treasury.ton, the largest holder of Tether's USDT jetton on TON
TETHER = 'UQAj-peZGPH-cC25EAv4Q-h8cBXszTmkch6ba6wXC8BM40qt'
# the wallet that owns the @notcoin username NFT (dns/notcoin.t.me)
NOTCOIN = 'EQC49Cjnz8velGVxYP7lMNDlzDO6V_vzcpqln6sqXrU1_zqx'


def get(path):
    # Without a key tonapi.io serves about one request per second
    time.sleep(1.2)
    res = live_fetch(API + path, headers={'Accept': 'application/json'})
    return res['code'], json.loads(res['content'])


class TestLiveTonapi(unittest.TestCase):
    """tonapi.io still serves, without a key, the answers sfp_tonapi parses."""

    def test_wallet_shape(self):
        code, account = get(f'accounts/{TETHER}')
        self.assertEqual('200', code)
        self.assertEqual(cryptocurrency.ton_raw(TETHER), account['address'])
        self.assertIsInstance(account['balance'], int)
        self.assertEqual('tether-treasury.ton', account['name'])

        code, jetton = get(f'accounts/{TETHER}/jettons/{USDT_JETTON}')
        self.assertEqual('200', code)
        self.assertEqual(cryptocurrency.ton_raw(USDT_JETTON), jetton['jetton']['address'])
        self.assertEqual(USDT_DECIMALS, jetton['jetton']['decimals'])
        self.assertTrue(jetton['balance'].isdigit())

        code, names = get(f'accounts/{TETHER}/dns/backresolve')
        self.assertEqual('200', code)
        self.assertIn('tether-treasury.ton', names['domains'])

    def test_username_nfts_and_errors(self):
        code, nfts = get(f'accounts/{NOTCOIN}/nfts?collection={TELEGRAM_USERNAMES}&limit=25')
        self.assertEqual('200', code)
        item = [i for i in nfts['nft_items'] if i.get('dns') == 'notcoin.t.me'][0]
        self.assertEqual(cryptocurrency.ton_raw(TELEGRAM_USERNAMES), item['collection']['address'])
        self.assertEqual(cryptocurrency.ton_raw(NOTCOIN), item['owner']['address'])

        code, missing = get(f'accounts/{NOTCOIN}/jettons/{USDT_JETTON}')
        self.assertEqual('404', code)
        self.assertIn('has no jetton wallet', missing['error'])

        code, error = get('accounts/notanaddress')
        self.assertEqual('400', code)
        self.assertIn('error', error)
