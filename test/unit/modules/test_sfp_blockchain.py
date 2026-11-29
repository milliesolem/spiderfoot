# Fixtures (test/unit/modules/fixtures/sfp_blockchain/), captured from blockchain.info on 2026-11-29:
#   balance_1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa.json          https://blockchain.info/balance?active=1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
#                                                           (the genesis block coinbase address)
#   balance_bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.json  the same query for the BIP-173 example address,
#                                                           which holds nothing
#   invalid_address.json                                    the HTTP 400 body returned for active=notanaddress
import unittest

from modules.sfp_blockchain import sfp_blockchain
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

GENESIS = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'
BIP173 = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'
API = r'^https://blockchain\.info/balance\?active='


class TestModuleBlockchain(unittest.TestCase):

    def test_opts(self):
        module = sfp_blockchain()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_blockchain()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_blockchain()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_blockchain()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self):
        return ModuleHarness(sfp_blockchain, self.default_options, opts=self.default_options)

    def test_formatBalance_is_exact_and_never_uses_exponents(self):
        self.assertEqual('107.73197529', sfp_blockchain.formatBalance(10773197529))
        self.assertEqual('0.0', sfp_blockchain.formatBalance(0))
        self.assertEqual('0.0000546', sfp_blockchain.formatBalance(5460))
        self.assertEqual('0.00000001', sfp_blockchain.formatBalance(1))
        self.assertEqual('21000000.0', sfp_blockchain.formatBalance(2100000000000000))

    def test_handleEvent_reports_balance(self):
        with self.harness() as h:
            h.route(API + GENESIS + '$', json=fixture_json(f'sfp_blockchain/balance_{GENESIS}.json'))

            events = h.run('BITCOIN_ADDRESS', GENESIS)

            self.assertEqual(['BITCOIN_BALANCE'], [e.eventType for e in events])
            self.assertEqual(['107.73197529 BTC'], h.data('BITCOIN_BALANCE'))
            self.assertEqual('BITCOIN_ADDRESS', events[0].sourceEvent.eventType)
            self.assertEqual([f'https://blockchain.info/balance?active={GENESIS}'], h.urls())

    def test_handleEvent_reports_zero_balance(self):
        with self.harness() as h:
            h.route(API + BIP173 + '$', json=fixture_json(f'sfp_blockchain/balance_{BIP173}.json'))

            h.run('BITCOIN_ADDRESS', BIP173)

            self.assertEqual(['0.0 BTC'], h.data('BITCOIN_BALANCE'))

    def test_handleEvent_upper_case_bech32_address(self):
        # blockchain.info answers active=BC1QW508... with the lower-case address as the key (probed 2026-11-29)
        with self.harness() as h:
            h.route(API + BIP173.upper() + '$', json=fixture_json(f'sfp_blockchain/balance_{BIP173}.json'))

            h.run('BITCOIN_ADDRESS', BIP173.upper())

            self.assertEqual(['0.0 BTC'], h.data('BITCOIN_BALANCE'))

    def test_handleEvent_base58_key_is_case_sensitive(self):
        with self.harness() as h:
            h.route(API, json=fixture_json(f'sfp_blockchain/balance_{GENESIS}.json'))

            self.assertEqual([], h.run('BITCOIN_ADDRESS', GENESIS.lower()))

    def test_handleEvent_checks_each_address_once(self):
        with self.harness() as h:
            h.route(API, json=fixture_json(f'sfp_blockchain/balance_{GENESIS}.json'))

            h.run('BITCOIN_ADDRESS', GENESIS)
            h.run('BITCOIN_ADDRESS', GENESIS)

            self.assertEqual(1, len(h.requests))
            self.assertEqual(1, len(h.emitted()))

    def test_handleEvent_invalid_address_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_blockchain/invalid_address.json'), code=400)

            self.assertEqual([], h.run('BITCOIN_ADDRESS', 'notanaddress'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_response_for_another_address_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json(f'sfp_blockchain/balance_{GENESIS}.json'))

            self.assertEqual([], h.run('BITCOIN_ADDRESS', BIP173))

    def test_handleEvent_malformed_json_and_unreachable_emit_nothing(self):
        with self.harness() as h:
            h.route(API + GENESIS, text='{"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa": {"final_bal')
            self.assertEqual([], h.run('BITCOIN_ADDRESS', GENESIS))
            # unrouted: the empty failure response fetchUrl gives when the site is down
            self.assertEqual([], h.run('BITCOIN_ADDRESS', BIP173))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rate_limit_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text='Rate limit hit.', code=429)

            h.run('BITCOIN_ADDRESS', GENESIS)
            h.run('BITCOIN_ADDRESS', BIP173)

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
