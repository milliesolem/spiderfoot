# Fixtures (test/unit/modules/fixtures/sfp_blockchain/), captured from blockchain.info on 2026-11-29:
#   balance_1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa.json          https://blockchain.info/balance?active=1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
#                                                           (the genesis block coinbase address)
#   balance_bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.json  the same query for the BIP-173 example address,
#                                                           which holds nothing
#   invalid_address.json                                    the HTTP 400 body returned for active=notanaddress
# and from the Explorer's Bitcoin Cash store, api.blockchain.info/haskoin-store/bch/address/<address>/balance:
#   bch_balance_qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a.json  the CashAddr spec's example address
#                                                           (github.com/bitcoincashorg/bitcoincash.org, spec/cashaddr.md)
#   bch_balance_qpdfpjdpwdakqsnn9p0f7tegzucdwktsr5z9yaqz73.json  an address that was never used
#   bch_invalid_address.json                                the HTTP 404 body returned for .../address/notanaddress/balance
import unittest

from modules.sfp_blockchain import sfp_blockchain
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

GENESIS = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'
BIP173 = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'
API = r'^https://blockchain\.info/balance\?active='
BCH = 'bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a'
BCH_UNUSED = 'bitcoincash:qpdfpjdpwdakqsnn9p0f7tegzucdwktsr5z9yaqz73'
BCH_API = r'^https://api\.blockchain\.info/haskoin-store/bch/address/'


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

    def test_events(self):
        module = sfp_blockchain()
        self.assertEqual(['BITCOIN_ADDRESS', 'BITCOIN_CASH_ADDRESS'], module.watchedEvents())
        self.assertEqual(['BITCOIN_BALANCE', 'BITCOIN_CASH_BALANCE'], module.producedEvents())

    def bch_route(self, h, address, **kwargs):
        h.route(BCH_API + address.split(':')[1] + '/balance$',
                **(kwargs or dict(json=fixture_json(f"sfp_blockchain/bch_balance_{address.split(':')[1]}.json"))))

    def test_handleEvent_reports_bitcoin_cash_balance(self):
        with self.harness() as h:
            self.bch_route(h, BCH)

            events = h.run('BITCOIN_CASH_ADDRESS', BCH)

            self.assertEqual(['BITCOIN_CASH_BALANCE'], [e.eventType for e in events])
            self.assertEqual(['55.93777459 BCH'], h.data('BITCOIN_CASH_BALANCE'))
            self.assertEqual('BITCOIN_CASH_ADDRESS', events[0].sourceEvent.eventType)
            self.assertEqual(['https://api.blockchain.info/haskoin-store/bch/address/'
                              'qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a/balance'], h.urls())

    def test_handleEvent_bitcoin_cash_forms_are_checked_once(self):
        # with or without the prefix, in either case: one address
        with self.harness() as h:
            self.bch_route(h, BCH)

            for form in (BCH, BCH.split(':')[1], BCH.upper(), BCH.split(':')[1].upper()):
                h.run('BITCOIN_CASH_ADDRESS', form)

            self.assertEqual(1, len(h.requests))
            self.assertEqual(['55.93777459 BCH'], h.data('BITCOIN_CASH_BALANCE'))

    def test_handleEvent_token_aware_bitcoin_cash_address_is_looked_up_in_plain_form(self):
        # The CashAddr spec's example with the CashTokens token bit set: the same hash and
        # locking script. Haskoin keeps the coins under the plain form and answers
        # {"address":"bitcoincash:zpm2...","confirmed":0,"unconfirmed":0,...} for this one
        # (checked 2026-12-01), so it is never asked.
        with self.harness() as h:
            self.bch_route(h, BCH)

            for form in ('bitcoincash:zpm2qsznhks23z7629mms6s4cwef74vcwvrqekrq9w',
                         'ZPM2QSZNHKS23Z7629MMS6S4CWEF74VCWVRQEKRQ9W', BCH):
                h.run('BITCOIN_CASH_ADDRESS', form)

            self.assertEqual(['https://api.blockchain.info/haskoin-store/bch/address/'
                              'qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a/balance'], h.urls())
            self.assertEqual(['55.93777459 BCH'], h.data('BITCOIN_CASH_BALANCE'))
            self.assertEqual('bitcoincash:zpm2qsznhks23z7629mms6s4cwef74vcwvrqekrq9w',
                             h.emitted('BITCOIN_CASH_BALANCE')[0].sourceEvent.data)

    def test_handleEvent_reports_zero_bitcoin_cash_balance(self):
        with self.harness() as h:
            self.bch_route(h, BCH_UNUSED)

            h.run('BITCOIN_CASH_ADDRESS', BCH_UNUSED)

            self.assertEqual(['0.0 BCH'], h.data('BITCOIN_CASH_BALANCE'))

    def test_handleEvent_bitcoin_cash_balance_counts_unconfirmed(self):
        answer = fixture_json(f"sfp_blockchain/bch_balance_{BCH.split(':')[1]}.json")
        with self.harness() as h:
            self.bch_route(h, BCH, json=dict(answer, confirmed=100000, unconfirmed=-40000))

            h.run('BITCOIN_CASH_ADDRESS', BCH)

            self.assertEqual(['0.0006 BCH'], h.data('BITCOIN_CASH_BALANCE'))

    def test_handleEvent_invalid_bitcoin_cash_address_makes_no_request(self):
        with self.harness() as h:
            for data in ('notanaddress', BCH[:-1] + 'q', 'bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a',
                         'qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a/../../btc'):
                self.assertEqual([], h.run('BITCOIN_CASH_ADDRESS', data))
            self.assertEqual([], h.requests)

    def test_handleEvent_bitcoin_cash_not_found_emits_nothing(self):
        with self.harness() as h:
            self.bch_route(h, BCH, json=fixture_json('sfp_blockchain/bch_invalid_address.json'), code=404)

            self.assertEqual([], h.run('BITCOIN_CASH_ADDRESS', BCH))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_bitcoin_cash_unexpected_responses_emit_nothing(self):
        answer = fixture_json(f"sfp_blockchain/bch_balance_{BCH.split(':')[1]}.json")
        cases = [
            dict(text='{"address":"bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a","confir'),
            dict(json=dict(answer, address=BCH_UNUSED)),
            dict(json=dict(answer, confirmed='5593777459')),
            dict(json=dict(answer, unconfirmed=None)),
            dict(json=dict(answer, confirmed=True)),
            dict(json=dict(answer, confirmed=10, unconfirmed=-11)),
            dict(json=[answer]),
        ]
        for case in cases:
            with self.subTest(case=case), self.harness() as h:
                self.bch_route(h, BCH, **case)
                self.assertEqual([], h.run('BITCOIN_CASH_ADDRESS', BCH))
                self.assertFalse(h.module.errorState)

    def test_handleEvent_bitcoin_cash_rate_limit_sets_errorState(self):
        with self.harness() as h:
            self.bch_route(h, BCH, text='Rate limit hit.', code=429)

            h.run('BITCOIN_CASH_ADDRESS', BCH)
            h.run('BITCOIN_ADDRESS', GENESIS)

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
