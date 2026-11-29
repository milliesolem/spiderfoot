# Fixtures (test/unit/modules/fixtures/sfp_emailformat/), captured 2026-11-29:
#   d_example.com.html  https://www.email-format.com/d/example.com/ trimmed to two format examples and the
#                       first five rows of the address table; addresses are Cloudflare-obfuscated
#                       (data-cfemail) exactly as served.
import unittest

from modules.sfp_emailformat import sfp_emailformat
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

PAGE = r'^https://www\.email-format\.com/d/example\.com/$'
LISTED = ['email-me@example.com', 'ascii-local@example.com', 'annoyingperson1@example.com',
          'i.am.an.article.you.will.want@example.com', 'hr_vilin@example.com']


class TestModuleEmailformat(unittest.TestCase):

    def test_opts(self):
        module = sfp_emailformat()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_emailformat()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_emailformat()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_emailformat()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target='example.com'):
        return ModuleHarness(sfp_emailformat, self.default_options, opts=dict(self.default_options),
                             target_value=target, target_type='INTERNET_NAME')

    def test_decodeCfEmail(self):
        self.assertEqual('email-me@example.com', sfp_emailformat.decodeCfEmail('b5d0d8d4dcd998d8d0f5d0cdd4d8c5d9d09bd6dad8'))
        self.assertIsNone(sfp_emailformat.decodeCfEmail('zz'))

    def test_handleEvent_domain_emits_listed_addresses(self):
        with self.harness() as h:
            h.route(PAGE, text=fixture_text('sfp_emailformat/d_example.com.html'))

            h.run('DOMAIN_NAME', 'example.com')

            self.assertEqual([], h.unmatched)
            # The format samples (JohnSmith@, Smith@) outside the address table are not reported.
            self.assertEqual(LISTED, h.data('EMAILADDR'))
            self.assertEqual([], h.data('EMAILADDR_GENERIC'))
            for e in h.emitted():
                self.assertEqual('example.com', e.sourceEvent.data)

    def test_handleEvent_plain_and_generic_addresses(self):
        page = fixture_text('sfp_emailformat/d_example.com.html').replace(
            '<tbody>', '<tbody><tr><td>support@example.com</td></tr><tr><td>someone@example.org</td></tr>'
                       '<tr><td>0123abcd.1234567@example.com</td></tr>', 1)
        with self.harness() as h:
            h.route(PAGE, text=page)

            h.run('DOMAIN_NAME', 'example.com')

            self.assertEqual(['support@example.com'], h.data('EMAILADDR_GENERIC'))
            self.assertEqual(LISTED, h.data('EMAILADDR'))

    def test_handleEvent_unknown_domain_redirect_emits_nothing(self):
        with self.harness() as h:
            h.route(PAGE, text='<html><title>Find the email address format for millions of companies</title>'
                               '<tbody><tr><td>someone@example.com</td></tr></tbody></html>',
                    realurl='https://www.email-format.com/i/main/')

            h.run('DOMAIN_NAME', 'example.com')

            self.assertEqual([], h.emitted())

    def test_handleEvent_page_without_address_table_emits_nothing(self):
        page = fixture_text('sfp_emailformat/d_example.com.html')
        page = page[:page.index('<table')] + '</body></html>'
        with self.harness() as h:
            h.route(PAGE, text=page)

            h.run('DOMAIN_NAME', 'example.com')

            self.assertEqual([], h.emitted())

    def test_handleEvent_failed_fetch_emits_nothing(self):
        for code, body in [(None, None), (403, '<html>Attention Required! | Cloudflare</html>'), (200, '')]:
            with self.subTest(code=code):
                with self.harness() as h:
                    h.route(PAGE, text=body, code=code)

                    h.run('DOMAIN_NAME', 'example.com')

                    self.assertEqual([], h.emitted())

    def test_handleEvent_skips_duplicate_domain(self):
        with self.harness() as h:
            h.route(PAGE, text=fixture_text('sfp_emailformat/d_example.com.html'))

            h.run('DOMAIN_NAME', 'example.com')
            h.run('INTERNET_NAME', 'example.com')

            self.assertEqual(1, len(h.requests))
