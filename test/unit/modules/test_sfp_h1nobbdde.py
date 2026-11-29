# Fixtures (http://h1.nobbd.de/search.php?q=<domain>), real responses captured 2026-11-29:
#   fixtures/sfp_h1nobbdde/search_uber.html: three report rows of the q=uber.com results page plus one row from the
#       q=shopify.com page whose title does not name uber.com. Titles are HTML-escaped and wrapped in a Python bytes
#       literal (title="b&#039;...&#039; " or title="b&quot;...&quot; ").
#   fixtures/sfp_h1nobbdde/no_results.html: the whole body served for a query without results.
import unittest

from modules.sfp_h1nobbdde import sfp_h1nobbdde
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

SEARCH = r'^http://h1\.nobbd\.de/search\.php\?q='


class TestModuleH1nobbdde(unittest.TestCase):

    def test_opts(self):
        module = sfp_h1nobbdde()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_h1nobbdde()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_h1nobbdde()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_h1nobbdde()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self):
        return ModuleHarness(sfp_h1nobbdde, self.default_options, opts=dict(self.default_options),
                             target_value='uber.com', target_type='INTERNET_NAME')

    def test_handleEvent_reports_disclosures_naming_the_domain(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_h1nobbdde/search_uber.html'))
            h.run('DOMAIN_NAME', 'uber.com')

            self.assertEqual(['http://h1.nobbd.de/search.php?q=uber.com'], h.urls())
            self.assertEqual([
                'DOM based XSS via insecure parameter on [ https://uberpay-mock-psp.uber.com ]\n'
                '<SFURL>https://hackerone.com/reports/1767151</SFURL>',
                'Exposed Golang Pprof debugger at https://cn-geo1.uber.com/\n'
                '<SFURL>https://hackerone.com/reports/1385906</SFURL>',
                "Sensitive user information disclosure at bonjour.uber.com/marketplace/_rpc via the 'userUuid' parameter\n"
                '<SFURL>https://hackerone.com/reports/542340</SFURL>',
            ], h.data('VULNERABILITY_DISCLOSURE'))

    def test_handleEvent_requires_whole_domain_in_title(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_h1nobbdde/search_uber.html'))
            # 'ber.com' is inside uber.com but is not a separate name
            self.assertEqual([], h.run('DOMAIN_NAME', 'ber.com'))
            self.assertEqual(['admin.shopify.com: Shopify Flow continues sending internal emails to a configured '
                              'recipient after the staff author is removed\n'
                              '<SFURL>https://hackerone.com/reports/3628961</SFURL>'],
                             [e.data for e in h.run('DOMAIN_NAME', 'shopify.com')])

    def test_handleEvent_no_results_emits_nothing(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_h1nobbdde/no_results.html'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))

    def test_handleEvent_http_error_emits_nothing(self):
        with self.harness() as h:
            h.route(SEARCH, text='<html>Service Unavailable</html>', code=503, times=1)
            self.assertEqual([], h.run('DOMAIN_NAME', 'uber.com'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'shopify.com'))
            self.assertEqual(1, len(h.unmatched))

    def test_cleanTitle(self):
        self.assertEqual('XSS on a.example.com', sfp_h1nobbdde.cleanTitle('b&#039;XSS on a.example.com&#039; '))
        self.assertEqual("It's x.example.com", sfp_h1nobbdde.cleanTitle('b&quot;It&#039;s x.example.com&quot; '))
        self.assertEqual('Plain title on example.com', sfp_h1nobbdde.cleanTitle('Plain title on example.com'))
        self.assertEqual('', sfp_h1nobbdde.cleanTitle(None))
        # Escapes inside the bytes literal are decoded, UTF-8 included
        self.assertEqual("Can't log in on a.example.com", sfp_h1nobbdde.cleanTitle('b&#039;Can\\&#039;t log in on a.example.com&#039; '))
        self.assertEqual('XSS on ödeme.example.com', sfp_h1nobbdde.cleanTitle('b&#039;XSS on \\xc3\\xb6deme.example.com&#039;'))
        # Not a valid literal: fall back to stripping the wrapper
        self.assertEqual('XSS on ö.example.com', sfp_h1nobbdde.cleanTitle('b&#039;XSS on ö.example.com&#039;'))
