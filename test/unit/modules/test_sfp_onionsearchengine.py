# Fixtures (sfp_onionsearchengine/), captured 2026-11-29 with a browser User-Agent, styles
# and scripts removed:
#   search_page1.html     - https://onionsearchengine.com/search.php?q=%22torproject.org%22
#                           trimmed from ten results to three (Qubes OS, a Tor guide and the
#                           Kicksecure wiki), keeping one commented-out ad slot and the
#                           pagination with its "Next page" link.
#   search_last_page.html - the same query, &page=10 (the last page, no "Next page" link),
#                           trimmed to two results.
# The site dropped the url.php?u= redirect links and the "forward >" marker the module
# used to parse; results are now <li class="result-item"> with a direct href.
import unittest

from modules.sfp_onionsearchengine import sfp_onionsearchengine
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

QUBES = 'http://qubesosfasa4zl44o4tws22di6kepyzfeqv3tg4e3ztknltfxqrymdad.onion'
GUIDE = 'http://manual64tu3xq77tckhoezexmly3d24mikwu5ejeudan327wm6el7rqd.onion'
WIKI = 'http://www.w5j6stm77zs6652pgsij4awcjeel3eco7kvipheu6mtr623eyyehj4yd.onion/wiki/Reporting_Bugs'
TUTA = 'http://tutacomm6oqwlbbpd246mljjxpupuxxqj2jg5mfdyegeaetdauigslad.onion/blog/best-private-email-service'
LANDCHAD = 'http://hp3fgghdt2qwnltz5iotm35gsgtcdc5ytaegmqg72aedqultms6bzlad.onion/mail/validate/'
PAGE = r'^https://onionsearchengine\.com/search\.php\?q=%22torproject\.org%22&page={}$'


class TestModuleOnionsearchengine(unittest.TestCase):

    def test_opts(self):
        module = sfp_onionsearchengine()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_onionsearchengine()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_onionsearchengine()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_onionsearchengine()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_onionsearchengine, self.default_options, opts={**self.default_options, **opts},
                             target_value='torproject.org', target_type='INTERNET_NAME')

    def test_handleEvent_results_should_be_followed_across_pages(self):
        with self.harness(fetchlinks=False) as h:
            h.route(PAGE.format(1), text=fixture_text('sfp_onionsearchengine/search_page1.html'))
            h.route(PAGE.format(2), text=fixture_text('sfp_onionsearchengine/search_last_page.html'))
            h.run('DOMAIN_NAME', 'torproject.org')
            self.assertEqual([QUBES, GUIDE, WIKI, TUTA, LANDCHAD], h.data('DARKNET_MENTION_URL'))
            # The last page has no "Next page" link, so paging stops there.
            self.assertEqual(2, len(h.requests))
            self.assertEqual([], h.unmatched)

    def test_handleEvent_fetched_pages_must_mention_the_target(self):
        with self.harness(fetchlinks=True, max_pages=1) as h:
            h.route(PAGE.format(1), text=fixture_text('sfp_onionsearchengine/search_page1.html'))
            h.route(r'qubesosfasa4zl44', text='<html><body>Qubes OS</body></html>')
            h.route(r'manual64tu3xq77', text='<p>Download Tor Browser only from torproject.org, never from mirrors.</p>')
            h.run('DOMAIN_NAME', 'torproject.org')

            self.assertEqual([GUIDE], h.data('DARKNET_MENTION_URL'))
            self.assertEqual(['...<p>Download Tor Browser only from torproject.org, never from mirrors.</p>...'],
                             h.data('DARKNET_MENTION_CONTENT'))
            self.assertIs(h.emitted('DARKNET_MENTION_URL')[0], h.emitted('DARKNET_MENTION_CONTENT')[0].sourceEvent)
            # Unreachable onion pages are skipped.
            self.assertEqual([WIKI], h.unmatched)

    def test_handleEvent_should_stop_at_max_pages(self):
        with self.harness(fetchlinks=False, max_pages=1) as h:
            h.route(r'onionsearchengine\.com/search\.php', text=fixture_text('sfp_onionsearchengine/search_page1.html'))
            h.run('DOMAIN_NAME', 'torproject.org')
            self.assertEqual(1, len(h.requests))
            self.assertEqual(3, len(h.data('DARKNET_MENTION_URL')))

    def test_handleEvent_blacklisted_results_should_be_skipped(self):
        with self.harness(fetchlinks=False, max_pages=1, blacklist=['.*/wiki/.*']) as h:
            h.route(PAGE.format(1), text=fixture_text('sfp_onionsearchengine/search_page1.html'))
            h.run('DOMAIN_NAME', 'torproject.org')
            self.assertEqual([QUBES, GUIDE], h.data('DARKNET_MENTION_URL'))

    def test_handleEvent_error_page_should_emit_nothing(self):
        with self.harness(fetchlinks=False) as h:
            h.route(r'onionsearchengine\.com', code=503, text='<html>Service Unavailable</html>')
            self.assertEqual([], h.run('DOMAIN_NAME', 'torproject.org'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_page_without_results_should_emit_nothing(self):
        for body in ['<ul class="results-list" id="results-container"></ul>', '<html>Just a moment...</html>']:
            with self.harness(fetchlinks=False) as h:
                h.route(r'onionsearchengine\.com', text=body)
                self.assertEqual([], h.run('DOMAIN_NAME', 'torproject.org'))
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_non_ascii_names_should_be_sent_as_utf8(self):
        with self.harness(fetchlinks=False, max_pages=1) as h:
            h.route(r'onionsearchengine\.com/search\.php', text=fixture_text('sfp_onionsearchengine/search_last_page.html'))
            h.run('HUMAN_NAME', 'Çağrı Yılmaz')
            self.assertEqual(['https://onionsearchengine.com/search.php?q=%22%C3%87a%C4%9Fr%C4%B1+Y%C4%B1lmaz%22&page=1'],
                             h.urls())

    def test_handleEvent_human_names_skipped_when_disabled(self):
        with self.harness(fullnames=False) as h:
            self.assertEqual([], h.run('HUMAN_NAME', 'John Smith'))
            self.assertEqual([], h.requests)
