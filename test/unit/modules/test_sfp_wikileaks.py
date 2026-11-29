# Fixtures (test/unit/modules/fixtures/sfp_wikileaks/), captured 2026-11-29 from search.wikileaks.org:
#   search_stratfor.com_page1.html   query "stratfor.com", page 1: total-count, three result blocks
#                                    (picked for role addresses only) and the pager with a next link
#   search_stratfor.com_page50.html  same query, page 50 (the last): two result blocks, pager with
#                                    class="next disabled"
#   search_no_results.html           a query with "0 results"
import unittest

from modules.sfp_wikileaks import sfp_wikileaks
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModulewikileaks(unittest.TestCase):

    def test_opts(self):
        module = sfp_wikileaks()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_wikileaks()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_wikileaks()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_wikileaks()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_wikileaks, self.default_options, opts=dict(self.default_options, **opts),
                             target_value='stratfor.com', target_type='INTERNET_NAME')

    def test_results_become_leak_urls_with_their_excerpts(self):
        with self.harness(max_pages=1) as h:
            h.route(r'search\.wikileaks\.org/\?', text=fixture_text('sfp_wikileaks/search_stratfor.com_page1.html'))
            events = h.run('DOMAIN_NAME', 'stratfor.com')

            self.assertEqual(['LEAKSITE_URL', 'LEAKSITE_CONTENT'] * 3, [e.eventType for e in events])
            self.assertEqual([
                'https://wikileaks.org/gifiles/docs/29/2912555_logwatch-for-core-stratfor-com-linux-.html',
                'https://wikileaks.org/gifiles/docs/12/1248876_re-limbaugh-fw-stratfor-com-2723-fw-pakistan-more-rumors-of.html',
                'https://wikileaks.org/gifiles/docs/12/1251160_limbaugh-fw-stratfor-com-2723-fw-pakistan-more-rumors-of-al.html',
            ], h.data('LEAKSITE_URL'))

            content = h.data('LEAKSITE_CONTENT')[0]
            self.assertTrue(content.startswith('Logwatch for core.stratfor.com (Linux)\nGlobal Intelligence Files\n'))
            self.assertIn('From logwatch@core.stratfor.com To root@core.stratfor.com', content)
            self.assertNotIn('<b>', content)
            # Each excerpt hangs off the URL it came from.
            self.assertIs(events[0], events[1].sourceEvent)

            url = h.urls()[0]
            self.assertIn('query=%22stratfor.com%22', url)
            self.assertIn('released_date_start=&', url)
            self.assertIn('include_external_sources=True', url)
            self.assertNotIn('page=', url)

    def test_follows_next_page_until_pager_ends(self):
        with self.harness(max_pages=10) as h:
            h.route(r'&page=2', text=fixture_text('sfp_wikileaks/search_stratfor.com_page50.html'))
            h.route(r'search\.wikileaks\.org/\?', text=fixture_text('sfp_wikileaks/search_stratfor.com_page1.html'))
            h.run('DOMAIN_NAME', 'stratfor.com')

            # Page 1 has a "next" link, page 2 (a captured last page) has "next disabled".
            self.assertEqual(2, len(h.requests))
            self.assertIn('page=2', h.urls()[1])
            self.assertEqual(5, len(h.data('LEAKSITE_URL')))
            self.assertIn('https://wikileaks.org/gifiles/docs/29/2909873_internetseer-alert-for-http-www-stratfor-com-.html',
                          h.data('LEAKSITE_URL'))

    def test_max_pages_caps_paging(self):
        with self.harness(max_pages=3) as h:
            h.route(r'search\.wikileaks\.org/\?', text=fixture_text('sfp_wikileaks/search_stratfor.com_page1.html'))
            h.run('EMAILADDR', 'pr@stratfor.com')
            self.assertEqual(3, len(h.requests))
            # The same three documents on every page are only reported once.
            self.assertEqual(3, len(h.data('LEAKSITE_URL')))

    def test_daysback_sets_release_date_filter(self):
        with self.harness(daysback=30, external=False) as h:
            h.route(r'search\.wikileaks\.org/\?', text=fixture_text('sfp_wikileaks/search_no_results.html'))
            h.run('HUMAN_NAME', 'Example Person')
            url = h.urls()[0]
            self.assertRegex(url, r'released_date_start=\d{4}-\d{2}-\d{2}&')
            self.assertIn('include_external_sources=&', url)
            self.assertIn('query=%22Example+Person%22', url)

    def test_no_results_emits_nothing(self):
        with self.harness() as h:
            h.route(r'search\.wikileaks\.org/\?', text=fixture_text('sfp_wikileaks/search_no_results.html'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'qzxvkjwplm-nonexistent.example'))
            self.assertEqual(1, len(h.requests))

    def test_http_error_emits_nothing(self):
        with self.harness() as h:
            h.route(r'search\.wikileaks\.org/', text='Bad Gateway', code=502)
            self.assertEqual([], h.run('DOMAIN_NAME', 'stratfor.com'))
