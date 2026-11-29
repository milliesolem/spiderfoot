# Fixtures (sfp_skymem/), written on 2026-11-29:
#   srch_spiderfoot.net.html, srch_no_results.html, domain_p1.html,
#   domain_p2.html - synthetic pages. They reproduce the markup of a Skymem
#   /srch?q=<domain> results page archived by the Wayback Machine on
#   2025-12-30 (results table of <a href="/srch?q=<email>"> links and the
#   <a href="/domain/<id>?p=2"> "More emails" link), with every real address
#   replaced by placeholders. The /domain/<id>?p=N pager list is modelled on
#   the same links.
#   challenge.html - trimmed Cloudflare managed-challenge page that
#   https://www.skymem.info/srch answered to every automated client on
#   2026-11-29 (HTTP 403, cf-mitigated: challenge, "Just a moment...").
import unittest

from modules.sfp_skymem import sfp_skymem
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

OPTS = {'_fetchtimeout': 5, '_useragent': 'SpiderFoot', '_genericusers': 'info,postmaster,admin'}
SRCH = r'^https://www\.skymem\.info/srch\?q=spiderfoot\.net$'
DOMAIN = r'^https://www\.skymem\.info/domain/0123456789abcdef01234567\?p='


class TestModuleSkymem(unittest.TestCase):

    def test_opts(self):
        module = sfp_skymem()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_skymem()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_skymem()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_skymem()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self):
        return ModuleHarness(sfp_skymem, self.default_options, opts=OPTS)

    def test_handleEvent_search_and_domain_pages(self):
        with self.harness() as h:
            h.route(SRCH, text=fixture_text('sfp_skymem/srch_spiderfoot.net.html'))
            h.route(DOMAIN + r'1$', text=fixture_text('sfp_skymem/domain_p1.html'))
            h.route(DOMAIN + r'2$', text=fixture_text('sfp_skymem/domain_p2.html'))
            events = h.run('DOMAIN_NAME', 'spiderfoot.net')

        self.assertEqual([
            ('EMAILADDR', 'alice.example@spiderfoot.net'),
            ('EMAILADDR', 'bob.example@mail.spiderfoot.net'),
            ('EMAILADDR_GENERIC', 'info@spiderfoot.net'),
            ('EMAILADDR', 'carol.example@spiderfoot.net'),
            ('EMAILADDR', 'dave.example@spiderfoot.net'),
            ('EMAILADDR_GENERIC', 'postmaster@spiderfoot.net'),
        ], [(e.eventType, e.data) for e in events])
        # someone@example.org (unrelated domain) is not reported; paging stops at the last page
        self.assertEqual([
            'https://www.skymem.info/srch?q=spiderfoot.net',
            'https://www.skymem.info/domain/0123456789abcdef01234567?p=1',
            'https://www.skymem.info/domain/0123456789abcdef01234567?p=2',
        ], h.urls())

    def test_handleEvent_no_results(self):
        with self.harness() as h:
            h.route(SRCH, text=fixture_text('sfp_skymem/srch_no_results.html'))
            events = h.run('DOMAIN_NAME', 'spiderfoot.net')
        self.assertEqual([], events)
        self.assertEqual(1, len(h.requests))
        self.assertFalse(h.module.errorState)

    def test_handleEvent_cloudflare_challenge_sets_errorState(self):
        with self.harness() as h:
            errors = []
            h.module.error = errors.append
            h.route(r'skymem\.info', text=fixture_text('sfp_skymem/challenge.html'), code=403,
                    headers={'cf-mitigated': 'challenge', 'Server': 'cloudflare'})
            events = h.run('DOMAIN_NAME', 'spiderfoot.net')
            h.run('INTERNET_NAME', 'www.spiderfoot.net')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(1, len(h.requests))
        self.assertIn('Cloudflare challenge', errors[0])

    def test_handleEvent_http_error_emits_nothing(self):
        with self.harness() as h:
            h.route(SRCH, text='<html>Internal error, spiderfoot.net@example.com</html>', code=500)
            events = h.run('DOMAIN_NAME', 'spiderfoot.net')
        self.assertEqual([], events)
        self.assertFalse(h.module.errorState)

    def test_handleEvent_skips_duplicates(self):
        with self.harness() as h:
            h.route(SRCH, text=fixture_text('sfp_skymem/srch_no_results.html'))
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            h.run('DOMAIN_NAME', 'spiderfoot.net')
        self.assertEqual(1, len(h.requests))
