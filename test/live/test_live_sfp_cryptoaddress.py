"""Addresses in use today still pass spiderfoot.cryptocurrency's checks.

sfp_cryptoaddress (and target detection) only report addresses whose format
and checksum they know. A chain that starts using a new address form would
show up here as a real address that is refused. Each check reads the
addresses of recent transactions from a public explorer API (no key).
"""
import json
import unittest

from spiderfoot import cryptocurrency
from test.live.conftest import live_fetch

# Blockchair output types that carry no address, or one SpiderFoot does not
# report (Litecoin MWEB addresses are private)
SKIPPED_OUTPUT_TYPES = {'nulldata', 'nonstandard', 'multisig', 'pubkey', 'witness_unknown', 'witness_mweb_hogaddr',
                        'witness_mweb_pegin'}


class TestLiveCryptoaddress(unittest.TestCase):

    def blockchair_recipients(self, chain):
        res = live_fetch(f"https://api.blockchair.com/{chain}/outputs?limit=100&s=block_id(desc)")
        self.assertEqual('200', res['code'])
        rows = json.loads(res['content'])['data']
        self.assertTrue(rows)
        return [(r['type'], r['recipient']) for r in rows if r['type'] not in SKIPPED_OUTPUT_TYPES]

    def assert_all_valid(self, event_type, addresses):
        self.assertTrue(addresses)
        refused = [a for a in addresses if not cryptocurrency.validate(event_type, a)]
        self.assertEqual([], refused)
        self.assertEqual({event_type}, {cryptocurrency.detect(a) for a in addresses})

    def test_litecoin(self):
        self.assert_all_valid('LITECOIN_ADDRESS', [a for t, a in self.blockchair_recipients('litecoin')
                                                   if not a.startswith('3')])

    def test_dogecoin(self):
        self.assert_all_valid('DOGECOIN_ADDRESS', [a for _, a in self.blockchair_recipients('dogecoin')])

    def test_dash(self):
        self.assert_all_valid('DASH_ADDRESS', [a for _, a in self.blockchair_recipients('dash')])

    def test_bitcoin_cash(self):
        self.assert_all_valid('BITCOIN_CASH_ADDRESS', [a for _, a in self.blockchair_recipients('bitcoin-cash')])

    def test_ton(self):
        res = live_fetch('https://toncenter.com/api/v3/transactions?limit=15&sort=desc')
        self.assertEqual('200', res['code'])
        book = json.loads(res['content'])['address_book']
        self.assert_all_valid('TON_ADDRESS', [v['user_friendly'] for v in book.values()])
        self.assertTrue(all(cryptocurrency.detect(raw) == 'TON_ADDRESS' for raw in book))

    def test_xrp(self):
        body = json.dumps({'method': 'ledger', 'params': [{'ledger_index': 'validated', 'transactions': True,
                                                           'expand': True}]})
        res = live_fetch('https://s1.ripple.com:51234/', postData=body, headers={'Content-Type': 'application/json'})
        self.assertEqual('200', res['code'])
        txs = json.loads(res['content'])['result']['ledger']['transactions']
        self.assert_all_valid('XRP_ADDRESS', sorted({t[k] for t in txs for k in ('Account', 'Destination') if k in t}))
