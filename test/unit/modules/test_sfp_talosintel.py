# Fixtures (sfp_talosintel/):
#   terms_page.html   - trimmed copy of the page that https://snort.org/downloads/ip-block-list
#                       302-redirects to (https://snort.org/downloads/ip-block-list/terms),
#                       captured 2026-11-29; the CSRF token is redacted.
#   ip_block_list.txt - synthetic list in the historical plain-text format (one IPv4 per
#                       line). The real list can no longer be downloaded without accepting
#                       Cisco's terms in a browser, so no live copy was captured.
import unittest

from modules.sfp_talosintel import sfp_talosintel
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

LIST_URL = r'^https://snort\.org/downloads/ip-block-list$'
TERMS_URL = 'https://snort.org/downloads/ip-block-list/terms'


class TestModuleTalosintel(unittest.TestCase):

    def test_opts(self):
        module = sfp_talosintel()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_talosintel()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_talosintel()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_talosintel()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_talosintel, self.default_options, opts={**self.default_options, **opts},
                             target_value='192.0.2.10', target_type='IP_ADDRESS')

    def test_parseBlacklist_should_keep_only_ipv4_addresses(self):
        with self.harness() as h:
            ips = h.module.parseBlacklist(fixture_text('sfp_talosintel/ip_block_list.txt'))
            self.assertEqual(['192.0.2.10', '198.51.100.7', '203.0.113.99'], ips)

    def test_handleEvent_listed_ip_should_emit_malicious_and_blacklisted(self):
        with self.harness() as h:
            h.route(LIST_URL, text=fixture_text('sfp_talosintel/ip_block_list.txt'))
            h.run('IP_ADDRESS', '192.0.2.10')
            text = "Talos Intelligence [192.0.2.10]\n<SFURL>https://snort.org/downloads/ip-block-list</SFURL>"
            self.assertEqual([text], h.data('MALICIOUS_IPADDR'))
            self.assertEqual([text], h.data('BLACKLISTED_IPADDR'))
            self.assertIn('talosintel', h.cache)

    def test_handleEvent_netblock_containing_listed_ip_should_emit_netblock_types(self):
        with self.harness() as h:
            h.route(LIST_URL, text=fixture_text('sfp_talosintel/ip_block_list.txt'))
            h.run('NETBLOCK_OWNER', '198.51.100.0/24')
            h.run('NETBLOCK_MEMBER', '203.0.113.96/28')
            self.assertEqual(1, len(h.data('MALICIOUS_NETBLOCK')))
            self.assertEqual(1, len(h.data('BLACKLISTED_NETBLOCK')))
            self.assertEqual(1, len(h.data('MALICIOUS_SUBNET')))
            self.assertEqual(1, len(h.data('BLACKLISTED_SUBNET')))
            # The list is fetched once and then served from cache.
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_unlisted_ip_should_emit_nothing(self):
        with self.harness() as h:
            h.route(LIST_URL, text=fixture_text('sfp_talosintel/ip_block_list.txt'))
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.11'))
            self.assertEqual([], h.run('AFFILIATE_IPADDR', '192.0.2.12'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_terms_gate_should_set_errorState_and_not_cache(self):
        with self.harness() as h:
            h.route(LIST_URL, text=fixture_text('sfp_talosintel/terms_page.html'), realurl=TERMS_URL)
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.10'))
            self.assertTrue(h.module.errorState)
            self.assertNotIn('talosintel', h.cache)
            self.assertEqual([], h.run('IP_ADDRESS', '198.51.100.7'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_html_without_redirect_is_also_detected(self):
        with self.harness() as h:
            h.route(LIST_URL, text=fixture_text('sfp_talosintel/terms_page.html'))
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.10'))
            self.assertTrue(h.module.errorState)

    def test_cached_terms_page_is_ignored_and_list_refetched(self):
        with self.harness() as h:
            h.cache['talosintel'] = fixture_text('sfp_talosintel/terms_page.html')
            h.route(LIST_URL, text=fixture_text('sfp_talosintel/ip_block_list.txt'))
            h.run('IP_ADDRESS', '203.0.113.99')
            self.assertEqual(1, len(h.data('MALICIOUS_IPADDR')))
            self.assertEqual(1, len(h.requests))

    def test_blocklist_url_option_points_at_a_mirror(self):
        mirror = 'https://mirror.example.com/talos-ip-block-list.txt'
        with self.harness(blocklist_url=mirror) as h:
            h.route(r'^https://mirror\.example\.com/talos-ip-block-list\.txt$', text=fixture_text('sfp_talosintel/ip_block_list.txt'))
            h.run('IP_ADDRESS', '192.0.2.10')
            self.assertEqual([mirror], h.urls())
            self.assertIn(f"<SFURL>{mirror}</SFURL>", h.data('MALICIOUS_IPADDR')[0])

    def test_handleEvent_http_error_should_set_errorState(self):
        with self.harness() as h:
            h.route(LIST_URL, code=403, text='Forbidden')
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.10'))
            self.assertTrue(h.module.errorState)
