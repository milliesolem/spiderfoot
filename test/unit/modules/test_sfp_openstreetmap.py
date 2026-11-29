# Fixtures (Nominatim, https://nominatim.openstreetmap.org/search?format=json), all real responses captured
# 2026-11-29 with the module's 'SpiderFoot' User-Agent:
#   fixtures/sfp_openstreetmap/search_googleplex.json: q=1600 Amphitheatre Parkway, Mountain View, CA (two matches).
#   fixtures/sfp_openstreetmap/search_galata.json: q=Galata Kulesi, Beyoğlu, İstanbul sent as UTF-8 (the old
#       raw_unicode_escape encoding of the same query returned []).
#   fixtures/sfp_openstreetmap/search_none.json: a query with no match.
#   fixtures/sfp_openstreetmap/access_denied.txt: the HTTP 403 body Nominatim serves to stock library User-Agents.
import unittest
from unittest import mock

from modules.sfp_openstreetmap import sfp_openstreetmap
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

SEARCH = r'nominatim\.openstreetmap\.org/search\?'


class TestModuleopenstreetmap(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch('modules.sfp_openstreetmap.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_opts(self):
        module = sfp_openstreetmap()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_openstreetmap()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_openstreetmap()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_openstreetmap()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self):
        return ModuleHarness(sfp_openstreetmap, self.default_options, opts=dict(self.default_options),
                             target_value='google.com', target_type='INTERNET_NAME')

    def test_handleEvent_emits_coordinates_for_each_match(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_openstreetmap/search_googleplex.json'))
            events = h.run('PHYSICAL_ADDRESS', '1600 Amphitheatre Parkway, Mountain View, CA')

            self.assertEqual(['PHYSICAL_COORDINATES', 'PHYSICAL_COORDINATES'], [e.eventType for e in events])
            self.assertEqual(['37.4224858,-122.0855846', '37.4217636,-122.0846140'], h.data('PHYSICAL_COORDINATES'))
            self.assertEqual('SpiderFoot', h.requests[0]['useragent'])
            self.assertIn('format=json', h.urls()[0])

    def test_handleEvent_sends_non_ascii_address_as_utf8(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_openstreetmap/search_galata.json'))
            h.run('PHYSICAL_ADDRESS', 'Galata Kulesi, Beyoğlu, İstanbul')

            self.assertIn('q=Galata+Kulesi%2C+Beyo%C4%9Flu%2C+%C4%B0stanbul', h.urls()[0])
            self.assertEqual(['41.0256406,28.9742134'], h.data('PHYSICAL_COORDINATES'))

    def test_handleEvent_queries_the_cleaned_address(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_openstreetmap/search_none.json'))
            h.run('PHYSICAL_ADDRESS', 'c/o Jane Doe, Suite 400, 1600 Amphitheatre Parkway, Mountain View')
            h.run('PHYSICAL_ADDRESS', 'Attention: Accounts Payable, Level 3, 10 Downing Street, London')

            self.assertIn('q=1600+Amphitheatre+Parkway%2C+Mountain+View&', h.urls()[0])
            # The delivery prefix goes first, then the floor prefix it uncovered
            self.assertIn('q=10+Downing+Street%2C+London&', h.urls()[1])

    def test_handleEvent_skips_po_boxes(self):
        with self.harness() as h:
            self.assertEqual([], h.run('PHYSICAL_ADDRESS', 'PO Box 123, Springfield'))
            self.assertEqual([], h.requests)

    def test_handleEvent_no_match_emits_nothing(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_openstreetmap/search_none.json'))
            self.assertEqual([], h.run('PHYSICAL_ADDRESS', 'zzqqxxnonexistentplace12345'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(SEARCH, text='{"error": "Internal Server Error"', code=200)
            self.assertEqual([], h.run('PHYSICAL_ADDRESS', '10 Downing Street, London'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_access_denied_sets_errorState(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_openstreetmap/access_denied.txt'), code=403)
            self.assertEqual([], h.run('PHYSICAL_ADDRESS', '10 Downing Street, London'))
            self.assertTrue(h.module.errorState)

            h.run('PHYSICAL_ADDRESS', '1600 Amphitheatre Parkway, Mountain View, CA')
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_skips_duplicate_address(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_openstreetmap/search_googleplex.json'))
            h.run('PHYSICAL_ADDRESS', '1600 Amphitheatre Parkway, Mountain View, CA')
            self.assertEqual([], h.run('PHYSICAL_ADDRESS', '1600 Amphitheatre Parkway, Mountain View, CA'))
            self.assertEqual(1, len(h.requests))
