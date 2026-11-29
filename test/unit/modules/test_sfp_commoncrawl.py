# Fixtures (sfp_commoncrawl/), captured 2026-11-29:
#   collinfo.json - first 8 of the 130 entries of https://index.commoncrawl.org/collinfo.json
#                   (the index home page now loads this list with JavaScript).
#   cdx_spiderfoot_net.ndjson - first 6 lines of the real reply of
#       https://index.commoncrawl.org/CC-MAIN-2026-47-index?url=spiderfoot.net/*&output=json
#   cdx_no_captures.json - real 404 body for a host with no captures in that index.
#   cdx_backend_error_400.txt - real HTTP 400 text/plain body the index server returned for
#       CC-MAIN-2026-25 when it failed to read its own index files (the same query worked
#       moments later).
import json
import unittest


from modules.sfp_commoncrawl import sfp_commoncrawl
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

COLLINFO = r'^https://index\.commoncrawl\.org/collinfo\.json$'
CDX = r'^https://index\.commoncrawl\.org/CC-MAIN-\d{4}-\d{2}-index\?url='


class TestModuleCommoncrawl(unittest.TestCase):

    def test_opts(self):
        module = sfp_commoncrawl()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_commoncrawl()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_commoncrawl()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_commoncrawl()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_commoncrawl, self.default_options,
                             opts={**self.default_options, 'indexes': 3, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_getLatestIndexes_reads_collinfo_newest_first(self):
        with self.harness() as h:
            h.route(COLLINFO, json=fixture_json('sfp_commoncrawl/collinfo.json'))
            self.assertEqual(['CC-MAIN-2026-47', 'CC-MAIN-2026-43', 'CC-MAIN-2026-39'], h.module.getLatestIndexes())
            self.assertFalse(h.module.errorState)

    def test_getLatestIndexes_ignores_non_monthly_collections(self):
        collections = [{'id': 'CC-MAIN-2008-2009'}, {'id': 'CC-MAIN-2009-2010'}, {'id': 'CC-MAIN-2013-20'}]
        with self.harness(indexes=1) as h:
            h.route(COLLINFO, json=collections)
            self.assertEqual(['CC-MAIN-2013-20'], h.module.getLatestIndexes())

    def test_handleEvent_should_emit_captured_urls(self):
        no_captures = fixture_text('sfp_commoncrawl/cdx_no_captures.json')
        with self.harness() as h:
            h.route(COLLINFO, json=fixture_json('sfp_commoncrawl/collinfo.json'))
            h.route(r'CC-MAIN-2026-47-index\?url=spiderfoot\.net/\*&output=json$',
                    text=fixture_text('sfp_commoncrawl/cdx_spiderfoot_net.ndjson'))
            h.route(CDX, code=404, text=no_captures)
            h.run('INTERNET_NAME', 'spiderfoot.net')

            self.assertEqual([
                'https://www.spiderfoot.net/documentation',
                'https://www.spiderfoot.net/documentation/?ref=braedach.com',
                'https://www.spiderfoot.net/osint-for-cyber-threat-intelligence/',
                'https://www.spiderfoot.net/osint-for-it-asset-discovery/',
                'http://spiderfoot.net/path',
                'https://spiderfoot.net/path',
            ], h.data('LINKED_URL_INTERNAL'))
            # A 404 "No Captures found" from the older indexes is not an outage.
            self.assertFalse(h.module.errorState)
            self.assertEqual(4, len(h.requests))

    def test_handleEvent_no_captures_should_not_disable_module(self):
        no_captures = fixture_text('sfp_commoncrawl/cdx_no_captures.json')
        with self.harness() as h:
            h.route(COLLINFO, json=fixture_json('sfp_commoncrawl/collinfo.json'))
            h.route(CDX, code=404, text=no_captures)
            self.assertEqual([], h.run('INTERNET_NAME', 'nonexistent-host-zz9.spiderfoot.net'))
            self.assertFalse(h.module.errorState)
            h.run('INTERNET_NAME', 'www.spiderfoot.net')
            # The index list is fetched once; each host queries every index.
            self.assertEqual(1 + 3 + 3, len(h.requests))

    def test_handleEvent_malformed_lines_are_skipped(self):
        line = json.dumps({'urlkey': 'net,spiderfoot)/', 'url': 'https://www.spiderfoot.net/'})
        with self.harness(indexes=1) as h:
            h.route(COLLINFO, json=fixture_json('sfp_commoncrawl/collinfo.json'))
            h.route(CDX, text='{"truncated\n' + line + '\n["not", "a", "capture"]\n')
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual(['https://www.spiderfoot.net/'], h.data('LINKED_URL_INTERNAL'))

    def test_handleEvent_index_list_unavailable_should_set_errorState(self):
        with self.harness() as h:
            h.route(COLLINFO, code=404, text='Not Found')
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_transient_index_errors_skip_only_that_index(self):
        with self.harness() as h:
            h.route(COLLINFO, json=fixture_json('sfp_commoncrawl/collinfo.json'))
            h.route(r'CC-MAIN-2026-47-index\?', code=400, text=fixture_text('sfp_commoncrawl/cdx_backend_error_400.txt'))
            h.route(r'CC-MAIN-2026-43-index\?', code=502, text='<html><head><title>502 Bad Gateway</title></head></html>')
            h.route(r'CC-MAIN-2026-39-index\?', text=fixture_text('sfp_commoncrawl/cdx_spiderfoot_net.ndjson'))
            h.run('INTERNET_NAME', 'spiderfoot.net')

            self.assertFalse(h.module.errorState)
            self.assertEqual(6, len(h.data('LINKED_URL_INTERNAL')))
            self.assertEqual(4, len(h.requests))

            # The module keeps querying for later hosts.
            h.run('INTERNET_NAME', 'www.spiderfoot.net')
            self.assertEqual(4 + 3, len(h.requests))

    def test_handleEvent_blocked_should_set_errorState(self):
        with self.harness() as h:
            h.route(COLLINFO, json=fixture_json('sfp_commoncrawl/collinfo.json'))
            h.route(CDX, code=403, text='Forbidden')
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_rate_limited_should_set_errorState(self):
        with self.harness() as h:
            h.route(COLLINFO, json=fixture_json('sfp_commoncrawl/collinfo.json'))
            h.route(CDX, code=503, text='Please reduce your request rate.')
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(2, len(h.requests))
