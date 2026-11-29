# Fixtures (test/unit/modules/fixtures/sfp_debounce/), captured 2026-11-29 from
# https://disposable.debounce.io/?email=...:
#   disposable_true.json   reply for test@mailinator.com
#   disposable_false.json  reply for info@example.com
#   invalid_email.json     reply (HTTP 200) for the malformed input "notanemail"
import unittest

from modules.sfp_debounce import sfp_debounce
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

API = r'^https://disposable\.debounce\.io/\?email='


class TestModuleDebounce(unittest.TestCase):

    def test_opts(self):
        module = sfp_debounce()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_debounce()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_debounce()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_debounce()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self):
        return ModuleHarness(sfp_debounce, self.default_options, opts=dict(self.default_options),
                             target_value='mailinator.com', target_type='INTERNET_NAME')

    def test_handleEvent_disposable_address_is_flagged(self):
        with self.harness() as h:
            h.route(API + r'test%40mailinator\.com$', text=fixture_text('sfp_debounce/disposable_true.json'))

            h.run('EMAILADDR', 'test@mailinator.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['test@mailinator.com'], h.data('EMAILADDR_DISPOSABLE'))
            self.assertEqual(["{'disposable': 'true'}"], h.data('RAW_RIR_DATA'))
            for e in h.emitted():
                self.assertEqual('test@mailinator.com', e.sourceEvent.data)

    def test_handleEvent_address_is_url_encoded(self):
        with self.harness() as h:
            h.route(API + r'a%2Btag%40mailinator\.com$', text=fixture_text('sfp_debounce/disposable_true.json'))

            h.run('EMAILADDR', 'a+tag@mailinator.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['a+tag@mailinator.com'], h.data('EMAILADDR_DISPOSABLE'))

    def test_handleEvent_regular_address_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_debounce/disposable_false.json'))

            h.run('EMAILADDR', 'info@example.com')

            self.assertEqual([], h.emitted())

    def test_handleEvent_error_and_malformed_replies_emit_nothing(self):
        for code, body in [(200, fixture_text('sfp_debounce/invalid_email.json')),
                           (200, '{"disposable":'),
                           (200, '[]'),
                           (500, '{"disposable":"true"}'),
                           (None, None)]:
            with self.subTest(code=code, body=body):
                with self.harness() as h:
                    h.route(API, text=body, code=code)

                    h.run('EMAILADDR', 'test@mailinator.com')

                    self.assertEqual([], h.emitted())

    def test_handleEvent_skips_duplicate_address(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_debounce/disposable_true.json'))

            h.run('EMAILADDR', 'test@mailinator.com')
            h.run('EMAILADDR', 'test@mailinator.com')

            self.assertEqual(1, len(h.requests))
            self.assertEqual(1, len(h.data('EMAILADDR_DISPOSABLE')))
