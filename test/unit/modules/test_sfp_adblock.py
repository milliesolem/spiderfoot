# Fixtures (test/unit/modules/fixtures/sfp_adblock/):
#   easylist_excerpt.txt  lines copied verbatim from https://easylist-downloads.adblockplus.org/easylist.txt
#                         (EasyList version 202611290622, fetched 2026-11-29): the header, a few general
#                         block rules, ad-server rules, one site-specific "$~third-party" rule, element
#                         hiding rules (which the parser must skip) and one allowlist rule.
import unittest

from modules.sfp_adblock import sfp_adblock
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text, response

EASYLIST = r'^https://easylist-downloads\.adblockplus\.org/easylist\.txt$'


class TestModuleAdblock(unittest.TestCase):

    def test_opts(self):
        module = sfp_adblock()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_adblock()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_adblock()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_adblock()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target='adblock-tester.com', **opts):
        return ModuleHarness(sfp_adblock, self.default_options, opts=dict(self.default_options, **opts),
                             target_value=target, target_type='INTERNET_NAME')

    def test_handleEvent_external_ad_urls_are_reported(self):
        with self.harness() as h:
            h.route(EASYLIST, text=fixture_text('sfp_adblock/easylist_excerpt.txt'), times=1)

            h.run('PROVIDER_JAVASCRIPT', 'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js')
            h.run('LINKED_URL_EXTERNAL', 'https://www.googletagservices.com/tag/js/gpt.js')
            h.run('LINKED_URL_EXTERNAL', 'https://cdn.152media.com/tag.js')
            h.run('LINKED_URL_EXTERNAL', 'https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js')

            self.assertEqual([
                'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js',
                'https://www.googletagservices.com/tag/js/gpt.js',
                'https://cdn.152media.com/tag.js',
            ], h.data('URL_ADBLOCKED_EXTERNAL'))
            self.assertEqual({'URL_ADBLOCKED_EXTERNAL'}, h.types())
            self.assertEqual(['PROVIDER_JAVASCRIPT', 'LINKED_URL_EXTERNAL', 'LINKED_URL_EXTERNAL'],
                             [e.sourceEvent.eventType for e in h.emitted()])
            # The list is downloaded once, parsed once and kept in the cache
            self.assertEqual(1, len(h.requests))
            self.assertIn('adblock_https://easylist-downloads.adblockplus.org/easylist.txt', h.cache)
            self.assertFalse(h.module.errorState)

    def test_handleEvent_internal_urls_are_matched_as_first_party(self):
        with self.harness() as h:
            h.route(EASYLIST, text=fixture_text('sfp_adblock/easylist_excerpt.txt'))

            # ||adblock-tester.com/banners/$~third-party only applies to first-party requests
            h.run('LINKED_URL_INTERNAL', 'https://adblock-tester.com/banners/728x90.gif')
            # /banner.asp?$third-party must not apply to the site's own pages
            h.run('LINKED_URL_INTERNAL', 'https://adblock-tester.com/banner.asp?id=1')
            h.run('LINKED_URL_INTERNAL', 'https://adblock-tester.com/contact.html')

            self.assertEqual(['https://adblock-tester.com/banners/728x90.gif'], h.data('URL_ADBLOCKED_INTERNAL'))
            self.assertEqual({'URL_ADBLOCKED_INTERNAL'}, h.types())

    def test_handleEvent_uses_cached_list_with_configured_cache_period(self):
        with self.harness(cacheperiod=48) as h:
            asked = []

            def cache_get(label, hours):
                asked.append((label, hours))
                return fixture_text('sfp_adblock/easylist_excerpt.txt')

            h.sf.cacheGet = cache_get
            h.run('LINKED_URL_EXTERNAL', 'https://www.googletagservices.com/tag/js/gpt.js')

            self.assertEqual([('adblock_https://easylist-downloads.adblockplus.org/easylist.txt', 48)], asked)
            self.assertEqual([], h.requests)
            self.assertEqual(['https://www.googletagservices.com/tag/js/gpt.js'], h.data('URL_ADBLOCKED_EXTERNAL'))

    def test_handleEvent_bytes_blocklist_with_crlf_lines_is_decoded(self):
        with self.harness() as h:
            body = fixture_text('sfp_adblock/easylist_excerpt.txt').replace('\n', '\r\n').encode('utf-8')
            h.route(EASYLIST, response(content=body))

            h.run('LINKED_URL_EXTERNAL', 'https://www.googletagservices.com/tag/js/gpt.js')

            self.assertEqual(['https://www.googletagservices.com/tag/js/gpt.js'], h.data('URL_ADBLOCKED_EXTERNAL'))
            cached = h.cache['adblock_https://easylist-downloads.adblockplus.org/easylist.txt']
            self.assertIsInstance(cached, str)
            self.assertFalse(h.module.errorState)

    def test_handleEvent_blocklist_http_error_sets_errorState(self):
        with self.harness() as h:
            h.route(EASYLIST, text='<html>Not Found</html>', code=404)

            h.run('LINKED_URL_EXTERNAL', 'https://www.googletagservices.com/tag/js/gpt.js')
            h.run('LINKED_URL_EXTERNAL', 'https://cdn.152media.com/tag.js')

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            # No retry for every later event
            self.assertEqual(1, len(h.requests))
            self.assertEqual({}, h.cache)

    def test_handleEvent_empty_blocklist_sets_errorState(self):
        with self.harness() as h:
            h.route(EASYLIST, text='')

            h.run('PROVIDER_JAVASCRIPT', 'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js')

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)

    def test_handleEvent_no_blocklist_url_sets_errorState_without_fetching(self):
        with self.harness(blocklist='') as h:
            h.run('LINKED_URL_EXTERNAL', 'https://www.googletagservices.com/tag/js/gpt.js')

            self.assertEqual([], h.emitted())
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)
