# Fixtures (test/unit/modules/fixtures/sfp_iban/):
#   bank_details.html - constructed 2026-11-29: a bilingual (Turkish/English) bank
#     details table in the layouts sites print, using the example IBANs of the SWIFT
#     IBAN registry for TR, DE, BE and GB, plus one IBAN with wrong check digits.
import unittest

from modules.sfp_iban import sfp_iban
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleIban(unittest.TestCase):

    def test_opts(self):
        module = sfp_iban()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_iban()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_iban()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_iban()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_containing_iban_string_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_iban()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'IBAN_NUMBER'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = 'BE71096123456769'
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_iban)

        event_type = 'ROOT'
        event_data = 'BE71096123456769'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_not_containing_iban_string_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_iban()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_iban)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)

        self.assertIsNone(result)


class TestModuleIbanHarness(unittest.TestCase):

    def test_bank_details_page(self):
        with ModuleHarness(sfp_iban, self.default_options) as h:
            events = h.run('TARGET_WEB_CONTENT', fixture_text('sfp_iban/bank_details.html'))
            # The DE and BE IBANs are followed by "BIC ..." on the same line;
            # TR00... fails the mod 97 check.
            self.assertEqual([
                'TR330006100519786457841326',
                'DE89370400440532013000',
                'BE71096123456769',
                'GB82WEST12345698765432',
            ], [e.data for e in events])
            self.assertEqual({'IBAN_NUMBER'}, h.types())
            self.assertEqual({'Unknown'}, {e.moduleDataSource for e in events})

    def test_leaked_content_keeps_data_source(self):
        with ModuleHarness(sfp_iban, self.default_options) as h:
            evt = h.event('LEAKSITE_CONTENT', 'Hesap sahibi: ... IBAN TR33 0006 1005 1978 6457 8413 26 Şube: 1234')
            evt.moduleDataSource = 'pastebin.com'
            h.module.handleEvent(evt)
            self.assertEqual(['TR330006100519786457841326'], h.data('IBAN_NUMBER'))
            self.assertEqual('pastebin.com', h.emitted()[0].moduleDataSource)

    def test_ibans_grouped_with_non_breaking_spaces(self):
        with ModuleHarness(sfp_iban, self.default_options) as h:
            h.run('TARGET_WEB_CONTENT', '<td>IBAN&nbsp;TR33&nbsp;0006&nbsp;1005&nbsp;1978&nbsp;6457&nbsp;8413&nbsp;26</td>'
                                        '<td>DE89 3704 0044 0532 0130 00 BIC COBADEFFXXX</td>')
            self.assertEqual(['TR330006100519786457841326', 'DE89370400440532013000'], h.data('IBAN_NUMBER'))

    def test_wrong_check_digits_or_length_produce_nothing(self):
        with ModuleHarness(sfp_iban, self.default_options) as h:
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', 'IBAN DE89 3704 0044 0532 0130 01 BIC COBADEFFXXX'))
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', 'IBAN BE71 0961 2345 676 BIC GKCCBEBB'))
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', 'Ref AB12 3456 7890 1234 5678'))
