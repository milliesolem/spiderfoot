# Fixtures (test/unit/modules/fixtures/sfp_cryptoaddress/):
#   torproject_donate_cryptocurrency.html - the wallet address list of
#     https://donate.torproject.org/cryptocurrency, fetched 2026-12-01: Bitcoin, Dogecoin,
#     Ethereum, Litecoin, Monero, Stellar and Zcash addresses.
#   getmonero_contributing_donate.html - "Donate" of https://www.getmonero.org/get-started/contributing/,
#     fetched 2026-12-01: the General Fund's Monero subaddress, its primary address and view key,
#     and a Bitcoin address.
#   seller_profiles.txt - constructed 2026-12-01: one DESCRIPTION_ABSTRACT per line, as
#     sfp_telegram, sfp_discord and sfp_forumaccounts write them, for a made-up game-cheat seller
#     taking Tron USDT, TON, Litecoin, Bitcoin Cash, XRP, Dash, Dogecoin and Bitcoin. The addresses were
#     generated from sha256("sfp_cryptoaddress fixture <coin>") with the encoders in
#     test/unit/spiderfoot/test_spiderfootcryptocurrency.py; the last line also holds a testnet TON
#     address, a Tron address with a typo and a transaction hash.
import unittest

from modules.sfp_cryptoaddress import sfp_cryptoaddress
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text

TRON = 'TP6GUW2NzpKnywxFMZKEB3Qc6mZ5wWj4AH'
TON = 'UQDwJycM4dArzq_2wgPJGalFdDlES7AfMC0fQhFxH3WPwx35'
XMR_GENERAL_FUND = '888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H'
# Tether's USDT TRC-20 contract and USDC's, the EIP-55 spec's first example and BIP-173's P2WPKH example
USDT_TRC20 = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
USDC_TRC20 = 'TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8'
EIP55 = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed'
BIP173 = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'


class TestModuleCryptoaddress(unittest.TestCase):

    def test_opts(self):
        module = sfp_cryptoaddress()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_cryptoaddress()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_cryptoaddress()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_cryptoaddress()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_containing_tron_address_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_cryptoaddress()
        module.setup(sf, dict())

        target = SpiderFootTarget('spiderfoot.net', 'INTERNET_NAME')
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'TRON_ADDRESS'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_cryptoaddress)

        evt = SpiderFootEvent('ROOT', 'example data TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t example data', '', '')

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_not_containing_address_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_cryptoaddress()
        module.setup(sf, dict())

        target = SpiderFootTarget('spiderfoot.net', 'INTERNET_NAME')
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_cryptoaddress)

        evt = SpiderFootEvent('ROOT', 'example data', '', '')
        result = module.handleEvent(evt)

        self.assertIsNone(result)


class TestModuleCryptoaddressHarness(unittest.TestCase):

    def test_produces_every_coin(self):
        self.assertEqual(['BITCOIN_ADDRESS', 'ETHEREUM_ADDRESS', 'TRON_ADDRESS', 'TON_ADDRESS', 'LITECOIN_ADDRESS',
                          'MONERO_ADDRESS', 'DOGECOIN_ADDRESS', 'BITCOIN_CASH_ADDRESS', 'XRP_ADDRESS', 'DASH_ADDRESS'],
                         sfp_cryptoaddress().producedEvents())

    def test_watches_text_but_nothing_lookups_emit(self):
        watched = sfp_cryptoaddress().watchedEvents()
        self.assertEqual(['TARGET_WEB_CONTENT', 'DESCRIPTION_ABSTRACT', 'LEAKSITE_CONTENT', 'DARKNET_MENTION_CONTENT'],
                         watched)
        for etype in ('RAW_RIR_DATA', 'MALICIOUS_CRYPTOCURRENCY_ADDRESS', 'MALICIOUS_BITCOIN_ADDRESS'):
            self.assertNotIn(etype, watched)
        self.assertFalse([t for t in watched if t.endswith(('_ADDRESS', '_BALANCE'))])

    def test_donation_page(self):
        with ModuleHarness(sfp_cryptoaddress, self.default_options) as h:
            events = h.run('TARGET_WEB_CONTENT', fixture_text('sfp_cryptoaddress/torproject_donate_cryptocurrency.html'))
            # Bitcoin and Ethereum are left to sfp_bitcoin and sfp_ethereum; Stellar and Zcash
            # are not supported.
            self.assertEqual([
                ('DOGECOIN_ADDRESS', 'DJwRnafcjDbzqWM5vsCphuyQuTc2QB3a8F'),
                ('LITECOIN_ADDRESS', 'MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs'),
                ('MONERO_ADDRESS', '4AcQxuMBUfJM7uAWpZP1Vs1BzQLC1QR6zZL3sMYdBuayWmpZHmaVYo7EQ3cSneyHYf2LRKJnRtrGz5ogZzjmmGygAyusEcJ'),
            ], [(e.eventType, e.data) for e in events])
            self.assertTrue(all(e.sourceEvent.eventType == 'TARGET_WEB_CONTENT' for e in events))

    def test_monero_addresses_and_not_the_view_key(self):
        with ModuleHarness(sfp_cryptoaddress, self.default_options) as h:
            h.run('TARGET_WEB_CONTENT', fixture_text('sfp_cryptoaddress/getmonero_contributing_donate.html'))
            self.assertEqual([XMR_GENERAL_FUND,
                              '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A'],
                             h.data('MONERO_ADDRESS'))
            self.assertEqual({'MONERO_ADDRESS'}, h.types())

    def test_profile_descriptions(self):
        lines = fixture_text('sfp_cryptoaddress/seller_profiles.txt').splitlines()
        with ModuleHarness(sfp_cryptoaddress, self.default_options, target_value='example_seller',
                           target_type='USERNAME') as h:
            found = [[(e.eventType, e.data) for e in h.run('DESCRIPTION_ABSTRACT', line)] for line in lines]
        self.assertEqual([
            [('TRON_ADDRESS', TRON), ('TON_ADDRESS', TON),
             ('LITECOIN_ADDRESS', 'ltc1q9rdvumx0mavukxucqvktt6v80dl074cxdu3gc5')],
            # CashAddr is reported with its prefix; in a description, Bitcoin addresses too
            [('BITCOIN_CASH_ADDRESS', 'bitcoincash:qpdfpjdpwdakqsnn9p0f7tegzucdwktsr5z9yaqz73'),
             ('XRP_ADDRESS', 'rDgFMksSexnTiLeqmKbv6W9NcLCmRGfnQm'),
             ('DASH_ADDRESS', 'XrapE7qcV3crrKQpDuHT2ZwfN3zo292g49'),
             ('DOGECOIN_ADDRESS', 'DDotSSUHSg7ZVtyTW23Wcy9tams1MQkXiL'),
             ('BITCOIN_ADDRESS', '15DETuPnWbHmkTq9GgbFGrFz3vFy7rHjoU')],
            # the Tron address was reported already; the testnet TON address, the typo and the
            # transaction hash are not addresses
            [('LITECOIN_ADDRESS', 'LbtvZuzDT9WpQyWPbJvNE7JzCxX16Qgm86')],
        ], found)

    def test_bitcoin_and_ethereum_outside_web_pages(self):
        # No other module reads descriptions, pastes or dark web mentions for these two
        # (sfp_bitcoin and sfp_ethereum read only TARGET_WEB_CONTENT); USDT on BEP-20,
        # ERC-20 and Polygon is paid to an Ethereum address.
        seller = (f"Telegram channel @cheatshop (Cheat Shop): Pay USDT TRC20 {USDT_TRC20} or USDT BEP20/ERC20 "
                  f"{EIP55} or BTC {BIP173}")
        expected = [('TRON_ADDRESS', USDT_TRC20), ('ETHEREUM_ADDRESS', EIP55), ('BITCOIN_ADDRESS', BIP173)]
        for etype in ('DESCRIPTION_ABSTRACT', 'LEAKSITE_CONTENT', 'DARKNET_MENTION_CONTENT'):
            with self.subTest(etype=etype), ModuleHarness(sfp_cryptoaddress, self.default_options) as h:
                self.assertEqual(expected, [(e.eventType, e.data) for e in h.run(etype, seller)])
        # in a web page they are left to sfp_bitcoin and sfp_ethereum, so they are not reported twice
        with ModuleHarness(sfp_cryptoaddress, self.default_options) as h:
            self.assertEqual([('TRON_ADDRESS', USDT_TRC20)],
                             [(e.eventType, e.data) for e in h.run('TARGET_WEB_CONTENT', f"<p>{seller}</p>")])

    def test_an_ethereum_address_is_reported_once_whatever_its_case(self):
        with ModuleHarness(sfp_cryptoaddress, self.default_options) as h:
            self.assertEqual([EIP55], [e.data for e in h.run('DESCRIPTION_ABSTRACT', f"BEP20: {EIP55}")])
            self.assertEqual([], h.run('DESCRIPTION_ABSTRACT', f"ERC20: {EIP55.lower()}"))

    def test_names_read_on_chain_are_not_searched(self):
        # sfp_trongrid, sfp_tonapi and sfp_xrpscan describe an address with the name its owner
        # set on chain; an address written there must not be looked up in turn
        with ModuleHarness(sfp_cryptoaddress, self.default_options) as h:
            for etype, address in (('TRON_ADDRESS', USDT_TRC20), ('TON_ADDRESS', TON),
                                   ('XRP_ADDRESS', 'rDgFMksSexnTiLeqmKbv6W9NcLCmRGfnQm')):
                with self.subTest(etype=etype):
                    lookup = h.event(etype, address)
                    self.assertEqual([], h.run('DESCRIPTION_ABSTRACT', f"account name: pay {USDC_TRC20}", lookup))
            # the same text in a profile description is searched
            profile = h.event('USERNAME', 'example_seller')
            found = h.run('DESCRIPTION_ABSTRACT', f"account name: pay {USDC_TRC20}", profile)
            self.assertEqual([USDC_TRC20], [e.data for e in found])

    def test_url_encoded_payment_links(self):
        page = ('<img src="https://chart.example/qr?cht=qr&chl=litecoin%3Altc1qr0467sws40gy7akta0k6tarks2f5ttdljzp4rz">'
                f'<a href="https://t.me/share/url?text=Send%20to%20{TRON}">share</a>')
        with ModuleHarness(sfp_cryptoaddress, self.default_options) as h:
            self.assertEqual([('LITECOIN_ADDRESS', 'ltc1qr0467sws40gy7akta0k6tarks2f5ttdljzp4rz'),
                              ('TRON_ADDRESS', TRON)],
                             [(e.eventType, e.data) for e in h.run('TARGET_WEB_CONTENT', page)])

    def test_pastes_and_dark_web_mentions(self):
        with ModuleHarness(sfp_cryptoaddress, self.default_options) as h:
            self.assertEqual([TRON], [e.data for e in h.run('LEAKSITE_CONTENT', f"send to {TRON} only")])
            self.assertEqual([TON], [e.data for e in h.run('DARKNET_MENTION_CONTENT', f"...wallet {TON}...")])

    def test_each_address_is_reported_once_per_scan(self):
        with ModuleHarness(sfp_cryptoaddress, self.default_options) as h:
            self.assertEqual(1, len(h.run('TARGET_WEB_CONTENT', f"<p>{TRON}</p>")))
            self.assertEqual([], h.run('DESCRIPTION_ABSTRACT', f"Telegram channel @example: {TRON}"))
            self.assertEqual([TON], [e.data for e in h.run('TARGET_WEB_CONTENT', f"<p>{TRON} {TON}</p>")])
            # and the same content is not parsed twice
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', f"<p>{TRON} {TON}</p>"))
            self.assertEqual(2, len(h.emitted()))

    def test_a_new_scan_reports_again(self):
        for _ in range(2):
            with ModuleHarness(sfp_cryptoaddress, self.default_options) as h:
                self.assertEqual([TRON], [e.data for e in h.run('TARGET_WEB_CONTENT', TRON)])
