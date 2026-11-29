# Fixtures (test/unit/modules/fixtures/sfp_creditcard/), captured 2026-11-29:
#   stripe_testing_card_numbers.txt - the "Brand / Number / CVC / Date" table of
#     https://docs.stripe.com/testing as embedded in the page (Markdoc JSON); all
#     numbers are Stripe's published test cards.
import unittest

from modules.sfp_creditcard import sfp_creditcard
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleCreditCard(unittest.TestCase):

    def test_opts(self):
        module = sfp_creditcard()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_creditcard()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_creditcard()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_creditcard()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_containing_creditcard_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_creditcard()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'CREDIT_CARD_NUMBER'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = '4111111111111111'
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_creditcard)

        event_type = 'ROOT'
        event_data = 'example data 4111 1111 1111 1111 example data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_not_containing_creditcard_string_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_creditcard()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_creditcard)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)

        self.assertIsNone(result)


STRIPE_TEST_CARDS = [
    '4242424242424242', '4000056655665556', '5555555555554444', '2223003122003222',
    '5200828282828210', '5105105105105100', '378282246310005', '371449635398431',
    '6011111111111117', '6011000990139424', '6011981111111113', '3056930009020004',
    '36227206271667', '6555900000604105', '3566002020360505', '6200000000000005',
    '6200000000000047', '6205500000000000004',
]


class TestModuleCreditCardHarness(unittest.TestCase):

    def test_stripe_test_card_table(self):
        with ModuleHarness(sfp_creditcard, self.default_options) as h:
            evt = h.event('LEAKSITE_CONTENT', fixture_text('sfp_creditcard/stripe_testing_card_numbers.txt'))
            evt.moduleDataSource = 'pastebin.com'
            h.module.handleEvent(evt)
            self.assertEqual({'CREDIT_CARD_NUMBER'}, h.types())
            self.assertEqual(STRIPE_TEST_CARDS, h.data('CREDIT_CARD_NUMBER'))
            self.assertEqual({'pastebin.com'}, {e.moduleDataSource for e in h.emitted()})

    def test_grouped_numbers_followed_by_other_digits_or_dashes(self):
        dump = ('4242-4242-4242-4242|12/27|123\n'
                '5555 5555 5555 4444 123 12/27\n'
                '3782 822463 10005\n')
        with ModuleHarness(sfp_creditcard, self.default_options) as h:
            h.run('DARKNET_MENTION_CONTENT', dump)
            self.assertEqual(['4242424242424242', '5555555555554444', '378282246310005'], h.data('CREDIT_CARD_NUMBER'))

    def test_luhn_valid_numbers_outside_card_ranges_are_ignored(self):
        # Luhn-valid, but a millisecond timestamp and an order number, not card prefixes
        with ModuleHarness(sfp_creditcard, self.default_options) as h:
            self.assertEqual([], h.run('LEAKSITE_CONTENT', 'created=1795931508018 order=1234567812345670'))

    def test_luhn_invalid_numbers_are_ignored(self):
        with ModuleHarness(sfp_creditcard, self.default_options) as h:
            self.assertEqual([], h.run('LEAKSITE_CONTENT', 'card 4242 4242 4242 4241 and 5555-5555-5555-4445'))

    def test_troy_and_mir_cards_are_reported(self):
        with ModuleHarness(sfp_creditcard, self.default_options) as h:
            h.run('LEAKSITE_CONTENT', 'troy 9792 0000 0000 0003 mir 2200000000000004')
            self.assertEqual(['9792000000000003', '2200000000000004'], h.data('CREDIT_CARD_NUMBER'))

    def test_neighbouring_numbers_are_not_joined(self):
        # Removing every space would join these numbers into the
        # Luhn-valid Visa number 4111111111111111.
        with ModuleHarness(sfp_creditcard, self.default_options) as h:
            self.assertEqual([], h.run('LEAKSITE_CONTENT', 'order 4111 111 111 111 111 items'))
