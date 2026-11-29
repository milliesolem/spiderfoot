import unittest

from modules.sfp_crossref import sfp_crossref
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleCrossref(unittest.TestCase):

    def test_opts(self):
        module = sfp_crossref()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_crossref()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_crossref()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_crossref()
        self.assertIsInstance(module.producedEvents(), list)

    # Fixtures: fixtures/sfp_crossref/links_back.html and no_link.html are hand-written pages (2026-11-29). The
    # module has no fixed data source; it fetches whatever external site an event names and looks for links to
    # the target in it.
    def harness(self, **opts):
        return ModuleHarness(sfp_crossref, self.default_options, opts={**self.default_options, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_linked_url_linking_back_is_affiliate(self):
        with self.harness() as h:
            h.dns_answer('A', 'partners.example.com', ['192.0.2.20'])
            h.route(r'^https://partners\.example\.com/tech/$', text=fixture_text('sfp_crossref/links_back.html'))
            evt = h.event('LINKED_URL_EXTERNAL', 'https://partners.example.com/tech/')
            evt.moduleDataSource = 'Example Source'
            h.module.handleEvent(evt)
            events = h.emitted()

            self.assertEqual(['AFFILIATE_INTERNET_NAME', 'AFFILIATE_WEB_CONTENT'], [e.eventType for e in events])
            self.assertEqual(['Example Source', 'Example Source'], [e.moduleDataSource for e in events])
            self.assertEqual(['partners.example.com'], h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual([fixture_text('sfp_crossref/links_back.html')], h.data('AFFILIATE_WEB_CONTENT'))
            # The web content hangs off the affiliate host name, which hangs off the input URL
            self.assertIs(events[0], events[1].sourceEvent)
            self.assertEqual('LINKED_URL_EXTERNAL', events[0].sourceEvent.eventType)
            self.assertEqual(['https://partners.example.com/tech/'], h.urls())

    def test_handleEvent_similardomain_linking_back_feeds_correlation(self):
        with self.harness() as h:
            h.dns_answer('A', 'spiderfoot.org', ['192.0.2.21'])
            h.route(r'^http://spiderfoot\.org$', text=fixture_text('sfp_crossref/links_back.html'))
            events = h.run('SIMILARDOMAIN', 'SpiderFoot.org')

            # correlations/strong_similardomain_crossref.yaml matches exactly this shape
            self.assertEqual('AFFILIATE_INTERNET_NAME', events[0].eventType)
            self.assertEqual('spiderfoot.org', events[0].data)
            self.assertEqual('SIMILARDOMAIN', events[0].sourceEvent.eventType)
            self.assertEqual('Unknown', events[0].moduleDataSource)

    def test_handleEvent_similardomain_is_only_fetched_once(self):
        with self.harness() as h:
            h.dns_answer('A', 'spiderfoot.org', ['192.0.2.21'])
            h.route(r'^http://spiderfoot\.org$', text=fixture_text('sfp_crossref/no_link.html'))
            h.run('SIMILARDOMAIN', 'spiderfoot.org')
            h.run('SIMILARDOMAIN', 'spiderfoot.org')
            h.run('CO_HOSTED_SITE', 'SPIDERFOOT.ORG')
            self.assertEqual(['http://spiderfoot.org'], h.urls())

    def test_handleEvent_similardomain_after_cohosted_site_still_feeds_correlation(self):
        with self.harness() as h:
            h.dns_answer('A', 'spiderfoot.org', ['192.0.2.21'])
            h.route(r'^http://spiderfoot\.org$', text=fixture_text('sfp_crossref/links_back.html'))
            first = h.run('CO_HOSTED_SITE', 'spiderfoot.org')
            second = h.run('SIMILARDOMAIN', 'spiderfoot.org')
            third = h.run('SIMILARDOMAIN', 'spiderfoot.org')

            # One fetch; the verdict is re-used for the SIMILARDOMAIN
            self.assertEqual(['http://spiderfoot.org'], h.urls())
            self.assertEqual(['AFFILIATE_INTERNET_NAME', 'AFFILIATE_WEB_CONTENT'], [e.eventType for e in first])
            self.assertEqual([('AFFILIATE_INTERNET_NAME', 'spiderfoot.org')], [(e.eventType, e.data) for e in second])
            self.assertEqual('SIMILARDOMAIN', second[0].sourceEvent.eventType)
            self.assertEqual([], third)

    def test_handleEvent_base_url_is_fetched_once_per_site(self):
        with self.harness() as h:
            h.dns_answer('A', 'blog.example.com', ['192.0.2.22'])
            h.route(r'^https://blog\.example\.com/2026/', text=fixture_text('sfp_crossref/no_link.html'))
            h.route(r'^https://blog\.example\.com$', text=fixture_text('sfp_crossref/links_back.html'))
            h.run('LINKED_URL_EXTERNAL', 'https://blog.example.com/2026/11/post.html')
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://blog.example.com/2026/12/other.html'))

            self.assertEqual(['https://blog.example.com/2026/11/post.html', 'https://blog.example.com',
                              'https://blog.example.com/2026/12/other.html'], h.urls())
            self.assertEqual(['blog.example.com'], h.data('AFFILIATE_INTERNET_NAME'))

    def test_handleEvent_checks_base_url_when_page_has_no_link(self):
        with self.harness() as h:
            h.dns_answer('A', 'blog.example.com', ['192.0.2.22'])
            h.route(r'^https://blog\.example\.com/2026/11/post\.html$', text=fixture_text('sfp_crossref/no_link.html'))
            h.route(r'^https://blog\.example\.com$', text=fixture_text('sfp_crossref/links_back.html'))
            events = h.run('LINKED_URL_EXTERNAL', 'https://blog.example.com/2026/11/post.html')

            self.assertEqual(['https://blog.example.com/2026/11/post.html', 'https://blog.example.com'], h.urls())
            self.assertEqual(['blog.example.com'], h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual([fixture_text('sfp_crossref/links_back.html')], h.data('AFFILIATE_WEB_CONTENT'))
            self.assertEqual(2, len(events))

    def test_handleEvent_checkbase_disabled(self):
        with self.harness(checkbase=False) as h:
            h.dns_answer('A', 'blog.example.com', ['192.0.2.22'])
            h.route(r'^https://blog\.example\.com/2026/11/post\.html$', text=fixture_text('sfp_crossref/no_link.html'))
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://blog.example.com/2026/11/post.html'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_page_without_link_emits_nothing(self):
        with self.harness() as h:
            h.dns_answer('A', 'www.example.com', ['192.0.2.23'])
            h.route(r'example\.com', text=fixture_text('sfp_crossref/no_link.html'))
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://www.example.com/page'))
            self.assertEqual([], h.run('CO_HOSTED_SITE', 'example.com'))

    def test_handleEvent_unreachable_site_emits_nothing(self):
        with self.harness() as h:
            h.dns_answer('A', 'www.example.com', ['192.0.2.23'])
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://www.example.com/page'))
            self.assertEqual(2, len(h.unmatched))

    def test_handleEvent_skips_target_and_unresolved_hosts(self):
        with self.harness() as h:
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://www.spiderfoot.net/about/'))
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://nxdomain.example.com/'))
            self.assertEqual([], h.run('DARKNET_MENTION_URL', 'http://exampleonionaddressxxxxxxxxx.onion/'))
            self.assertEqual([], h.requests)
