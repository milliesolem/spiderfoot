# Fixtures (test/unit/modules/fixtures/sfp_hashes/), fetched 2026-11-29:
#   node-v20.11.0_SHASUMS256.txt - first lines of https://nodejs.org/dist/v20.11.0/SHASUMS256.txt
#   maven_junit-4.13.2_checksums.html - the .md5 and .sha1 files of
#     https://repo1.maven.org/maven2/junit/junit/4.13.2/junit-4.13.2.jar laid out as a
#     download page that lists the MD5 twice
#   erc-55.md - https://raw.githubusercontent.com/ethereum/ERCs/master/ERCS/erc-55.md
#     (only 0x-prefixed Ethereum addresses, which are not SHA1 hashes)
import unittest

from modules.sfp_hashes import sfp_hashes
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleHashes(unittest.TestCase):

    def test_opts(self):
        module = sfp_hashes()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_hashes()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_hashes()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_hashes()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_containing_hashes_string_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_hashes()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'HASH'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "[MD5] e17cff4eb3e8fbe6ca3b83fb47532dba"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_hashes)

        event_type = 'ROOT'
        event_data = 'example data e17cff4eb3e8fbe6ca3b83fb47532dba example data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_not_containing_hashes_string_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_hashes()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_hashes)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)

        self.assertIsNone(result)


class TestModuleHashesHarness(unittest.TestCase):

    def test_sha256_checksum_file(self):
        with ModuleHarness(sfp_hashes, self.default_options) as h:
            evt = h.event('RAW_FILE_META_DATA', fixture_text('sfp_hashes/node-v20.11.0_SHASUMS256.txt'))
            evt.moduleDataSource = 'Target Website'
            h.module.handleEvent(evt)
            self.assertEqual([
                '[SHA256] f76a47616ceb47b9766cb7182ec6b53100192349de6a8aebb11f3abce045748f',
                '[SHA256] 6f36120adc4a49657ceeb7e55b1d42fa58e1006f4ebd04e12a0c6858f58f7b1e',
                '[SHA256] 94e443d007e2882f8e5aecc85d978f7591520dc3b642adc7583b3cb0b3fc37d7',
                '[SHA256] f18a7438723d48417f5e9be211a2f3c0520ffbf8e02703469e5153137ca0f328',
                '[SHA256] c0ba02c905814258bd99a362027f8d4d2cc738218a9cf1dce2620e8735e3a80e',
                '[SHA256] d4b4ab81ebf1f7aab09714f834992f27270ad0079600da00c8110f8950ca6c5a',
            ], h.data('HASH'))
            self.assertEqual({'Target Website'}, {e.moduleDataSource for e in h.emitted()})

    def test_repeated_hash_is_reported_once(self):
        with ModuleHarness(sfp_hashes, self.default_options) as h:
            h.run('TARGET_WEB_CONTENT', fixture_text('sfp_hashes/maven_junit-4.13.2_checksums.html'))
            self.assertEqual(['[MD5] d98a9a02a99a9acd22d7653cbcc1f31f',
                              '[SHA1] 8ac9e16d933b6fb43bc7f576336b8f4d7eb5ba12'], h.data('HASH'))
            self.assertEqual('Unknown', h.emitted()[0].moduleDataSource)

    def test_ethereum_addresses_are_not_sha1_hashes(self):
        with ModuleHarness(sfp_hashes, self.default_options) as h:
            # The EIP-55 page lists only 0x-prefixed addresses
            h.run('TARGET_WEB_CONTENT', fixture_text('sfp_hashes/erc-55.md'))
            self.assertEqual([], [d for d in h.data('HASH') if d.startswith('[SHA1]')])

        with ModuleHarness(sfp_hashes, self.default_options) as h:
            # A bare SHA1 is still reported, also when the same value appears 0x-prefixed elsewhere
            h.run('TARGET_WEB_CONTENT', 'to 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed '
                                        'sha1 8ac9e16d933b6fb43bc7f576336b8f4d7eb5ba12 '
                                        'again 0x8ac9e16d933b6fb43bc7f576336b8f4d7eb5ba12')
            self.assertEqual(['[SHA1] 8ac9e16d933b6fb43bc7f576336b8f4d7eb5ba12'], h.data('HASH'))

    def test_hex_strings_of_other_lengths_are_ignored(self):
        with ModuleHarness(sfp_hashes, self.default_options) as h:
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', 'build 4f9a8b7c6d5e commit-ish 0123456789abcdef0123456789abcdef01'))
