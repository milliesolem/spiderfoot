# Fixtures (test/unit/modules/fixtures/sfp_ethereum/), fetched 2026-11-29:
#   erc-55.md - https://raw.githubusercontent.com/ethereum/ERCs/master/ERCS/erc-55.md
#     (EIP-55 checksum test vectors)
#   eip-155.md - https://raw.githubusercontent.com/ethereum/EIPs/master/EIPS/eip-155.md
#     (one address next to a 32 byte signing hash, a private key and RLP blobs)
import unittest

from modules.sfp_ethereum import sfp_ethereum
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleEthereum(unittest.TestCase):

    def test_opts(self):
        module = sfp_ethereum()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_ethereum()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_ethereum()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_ethereum()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_containing_ethereum_string_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_ethereum()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'ETHEREUM_ADDRESS'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = '0x89205A3A3b2A69De6Dbf7f01ED13B2108B2c43e7'
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_ethereum)

        event_type = 'ROOT'
        event_data = 'example data 0x89205A3A3b2A69De6Dbf7f01ED13B2108B2c43e7 example data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_not_containing_ethereum_string_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_ethereum()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_ethereum)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)

        self.assertIsNone(result)


class TestModuleEthereumHarness(unittest.TestCase):

    def test_eip55_vectors(self):
        with ModuleHarness(sfp_ethereum, self.default_options) as h:
            events = h.run('TARGET_WEB_CONTENT', fixture_text('sfp_ethereum/erc-55.md'))
            # Each address once, as first written; the all lower case copy of
            # 0xfB69...d359 in the page is the same address.
            self.assertEqual([
                '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
                '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359',
                '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB',
                '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb',
                '0x52908400098527886E0F7030069857D2E4169EE7',
                '0x8617E340B3D01FA5F11F306F4090FD50E238070D',
                '0xde709f2102306220921060314715629080e2fb77',
                '0x27b1fdb04752bbc536007a920d24acb045561c26',
            ], [e.data for e in events])
            self.assertEqual({'ETHEREUM_ADDRESS'}, h.types())

    def test_hashes_and_keys_are_not_addresses(self):
        with ModuleHarness(sfp_ethereum, self.default_options) as h:
            h.run('TARGET_WEB_CONTENT', fixture_text('sfp_ethereum/eip-155.md'))
            self.assertEqual(['0x3535353535353535353535353535353535353535'], h.data('ETHEREUM_ADDRESS'))

    def test_addresses_in_json_and_attributes(self):
        content = ('{"to":"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"}'
                   '<a href="https://etherscan.io/address/0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359">')
        with ModuleHarness(sfp_ethereum, self.default_options) as h:
            h.run('TARGET_WEB_CONTENT', content)
            self.assertEqual(['0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359'],
                             h.data('ETHEREUM_ADDRESS'))

    def test_transaction_hash_produces_nothing(self):
        with ModuleHarness(sfp_ethereum, self.default_options) as h:
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', 'tx 0xdaf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53'))
