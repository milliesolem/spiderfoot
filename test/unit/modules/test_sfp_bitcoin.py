# Fixtures (test/unit/modules/fixtures/sfp_bitcoin/), fetched 2026-11-29:
#   bip350_segwit_vectors.mediawiki - "Test vectors for v0-v16 native segregated
#     witness addresses" from https://raw.githubusercontent.com/bitcoin/bips/master/bip-0350.mediawiki
#   bip21_examples.mediawiki - "Examples" from https://raw.githubusercontent.com/bitcoin/bips/master/bip-0021.mediawiki
#     (its addresses are intentionally invalid)
#   bitcoin_wiki_genesis_block.html - "Block reward" section of https://en.bitcoin.it/wiki/Genesis_block
import unittest

from modules.sfp_bitcoin import sfp_bitcoin
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleBitcoin(unittest.TestCase):

    def test_opts(self):
        module = sfp_bitcoin()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_bitcoin()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_bitcoin()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_bitcoin()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_containing_bitcoin_string_in_legacy_base58_format_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_bitcoin()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'BITCOIN_ADDRESS'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = '1HesYJSP1QqcyPEjnQ9vzBL1wujruNGe7R'
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_bitcoin)

        event_type = 'ROOT'
        event_data = 'example data 1HesYJSP1QqcyPEjnQ9vzBL1wujruNGe7R example data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_containing_bitcoin_string_in_bech32_format_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_bitcoin()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'BITCOIN_ADDRESS'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = 'bc1q4r8h8vqk02gnvlus758qmpk8jmajpy2ld23xtr73a39ps0r9z82qq0qqye'
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_bitcoin)

        event_type = 'ROOT'
        event_data = 'example data bc1q4r8h8vqk02gnvlus758qmpk8jmajpy2ld23xtr73a39ps0r9z82qq0qqye example data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_not_containing_bitcoin_string_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_bitcoin()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_bitcoin)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)

        self.assertIsNone(result)


class TestModuleBitcoinHarness(unittest.TestCase):

    def test_bip350_mainnet_vectors(self):
        with ModuleHarness(sfp_bitcoin, self.default_options) as h:
            events = h.run('TARGET_WEB_CONTENT', fixture_text('sfp_bitcoin/bip350_segwit_vectors.mediawiki'))
            # Only the valid mainnet addresses; testnet (tb1) and every
            # "invalid" vector (wrong checksum constant, bad witness version,
            # bad program length, padding, invalid characters) are dropped.
            self.assertEqual([
                'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
                'bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y',
                'bc1sw50qgdz25j',
                'bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs',
                'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0',
            ], [e.data for e in events])
            self.assertEqual({'BITCOIN_ADDRESS'}, h.types())

    def test_legacy_address_in_web_page(self):
        with ModuleHarness(sfp_bitcoin, self.default_options) as h:
            events = h.run('TARGET_WEB_CONTENT', fixture_text('sfp_bitcoin/bitcoin_wiki_genesis_block.html'))
            self.assertEqual(['1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'], h.data('BITCOIN_ADDRESS'))
            self.assertEqual('TARGET_WEB_CONTENT', events[0].sourceEvent.eventType)

    def test_invalid_checksum_addresses_are_ignored(self):
        with ModuleHarness(sfp_bitcoin, self.default_options) as h:
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', fixture_text('sfp_bitcoin/bip21_examples.mediawiki')))

    def test_addresses_in_attributes_uris_and_json(self):
        content = ('<a href="bitcoin:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa?amount=0.1">donate</a>'
                   '<span data-address="3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"></span>'
                   '{"btc":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"}'
                   ' https://mempool.space/address/bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4')
        with ModuleHarness(sfp_bitcoin, self.default_options) as h:
            h.run('TARGET_WEB_CONTENT', content)
            self.assertEqual(['1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy',
                              'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'], h.data('BITCOIN_ADDRESS'))

    def test_address_inside_a_longer_token_is_ignored(self):
        with ModuleHarness(sfp_bitcoin, self.default_options) as h:
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', 'id=x1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa '
                                                             'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4abc'))

    def test_same_content_is_only_parsed_once(self):
        content = fixture_text('sfp_bitcoin/bitcoin_wiki_genesis_block.html')
        with ModuleHarness(sfp_bitcoin, self.default_options) as h:
            h.run('TARGET_WEB_CONTENT', content)
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', content))
            self.assertEqual(1, len(h.emitted()))

    def test_only_bitcoin_and_only_exact_base58check(self):
        # A Litecoin P2SH ("M..."), a Dogecoin and a Tron address are other modules' to report,
        # and an extra leading "1" is a zero byte too many, not the genesis address.
        content = ('LTC MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs DOGE DJwRnafcjDbzqWM5vsCphuyQuTc2QB3a8F '
                   'TRC20 TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t 11A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa '
                   'BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4')
        with ModuleHarness(sfp_bitcoin, self.default_options) as h:
            h.run('TARGET_WEB_CONTENT', content)
            self.assertEqual(['bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'], h.data('BITCOIN_ADDRESS'))
