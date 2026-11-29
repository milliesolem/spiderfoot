# Fixtures (https://www.openbugbounty.org/search/?search=<host>):
#   fixtures/sfp_openbugbounty/cloudflare_challenge.html: the real HTTP 403 "Just a moment..." Cloudflare managed
#       challenge (header cf-mitigated: challenge) that every openbugbounty.org page returned on 2026-11-29.
#   fixtures/sfp_openbugbounty/search_results.html, no_results.html: written 2026-11-29 in the results markup the
#       parser was built for (<div class="cell1"><a href="/reports/...">host</a></div>), with made-up report IDs.
#       A live results page could not be captured because of the challenge above.
import unittest

from modules.sfp_openbugbounty import sfp_openbugbounty
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

SEARCH = r'www\.openbugbounty\.org/search/\?search='


class TestModuleOpenbugbounty(unittest.TestCase):

    def test_opts(self):
        module = sfp_openbugbounty()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_openbugbounty()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_openbugbounty()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_openbugbounty()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self):
        return ModuleHarness(sfp_openbugbounty, self.default_options, opts=dict(self.default_options),
                             target_value='example.com', target_type='INTERNET_NAME')

    def test_handleEvent_reports_host_and_subdomains(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_openbugbounty/search_results.html'))
            h.run('INTERNET_NAME', 'example.com')

            self.assertEqual(['https://www.openbugbounty.org/search/?search=example.com'], h.urls())
            self.assertEqual([
                'From openbugbounty.org: <SFURL>https://www.openbugbounty.org/reports/1000001/</SFURL>',
                'From openbugbounty.org: <SFURL>https://www.openbugbounty.org/reports/1000002/</SFURL>',
            ], h.data('VULNERABILITY_DISCLOSURE'))
            self.assertEqual({'VULNERABILITY_DISCLOSURE'}, h.types())

    def test_handleEvent_only_exact_subdomain_matches(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_openbugbounty/search_results.html'))
            h.run('INTERNET_NAME', 'shop.example.com')
            self.assertEqual(['From openbugbounty.org: <SFURL>https://www.openbugbounty.org/reports/1000002/</SFURL>'],
                             h.data('VULNERABILITY_DISCLOSURE'))

    def test_handleEvent_no_results_emits_nothing(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_openbugbounty/no_results.html'))
            self.assertEqual([], h.run('INTERNET_NAME', 'example.org'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_cloudflare_challenge_sets_errorState(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_openbugbounty/cloudflare_challenge.html'), code=403,
                    headers={'cf-mitigated': 'challenge', 'Server': 'cloudflare'})
            self.assertEqual([], h.run('INTERNET_NAME', 'example.com'))
            self.assertTrue(h.module.errorState)

            h.run('INTERNET_NAME', 'www.example.com')
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_challenge_body_without_header_sets_errorState(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_openbugbounty/cloudflare_challenge.html'), code=403)
            self.assertEqual([], h.run('INTERNET_NAME', 'example.com'))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_unreachable_or_error_emits_nothing(self):
        with self.harness() as h:
            h.route(SEARCH, text='Internal Server Error', code=500, times=1)
            self.assertEqual([], h.run('INTERNET_NAME', 'example.com'))
            self.assertEqual([], h.run('INTERNET_NAME', 'www.example.com'))
            self.assertFalse(h.module.errorState)
            self.assertEqual(1, len(h.unmatched))

    def test_handleEvent_escapes_query(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_openbugbounty/search_results.html'))
            # A regex metacharacter in the name must neither crash the parser nor match other hosts
            self.assertEqual([], h.run('INTERNET_NAME', 'www.example(com'))
            self.assertIn('search=www.example%28com', h.urls()[0])
