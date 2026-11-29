# Fixtures (OpenCorporates API v0.4; a key is required for every request and none was available):
#   fixtures/sfp_opencorporates/search_bp.json: GET /v0.4/companies/search, shaped like the search example of the
#       official API reference (https://api.opencorporates.com/documentation/API-Reference, read 2026-11-29), with the
#       documented "ABERDEEN BANK OF SCOTLAND NOMINEES LIMITED" result and the BP P.L.C. summary from the company example.
#   fixtures/sfp_opencorporates/company_bp.json: GET /v0.4/companies/gb/00102498, the reference's company example trimmed
#       to the fields the module reads, plus the documented structured registered_address object.
#   fixtures/sfp_opencorporates/error_401.json: real response to an unauthenticated request, captured 2026-11-29.
import unittest

from modules.sfp_opencorporates import sfp_opencorporates
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

SEARCH = r'api\.opencorporates\.com/v0\.4/companies/search\?'
COMPANY = r'api\.opencorporates\.com/v0\.4/companies/gb/00102498\?'


class TestModuleOpencorporates(unittest.TestCase):

    def test_opts(self):
        module = sfp_opencorporates()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_opencorporates()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_opencorporates()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_opencorporates()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_opencorporates, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', **opts},
                             target_value='bp.com', target_type='INTERNET_NAME')

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('COMPANY_NAME', 'BP P.L.C.'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_handleEvent_company_details(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_opencorporates/search_bp.json'))
            h.route(COMPANY, text=fixture_text('sfp_opencorporates/company_bp.json'))
            events = h.run('COMPANY_NAME', 'BP P.L.C.')

            self.assertEqual(['PHYSICAL_ADDRESS', 'COMPANY_NAME', 'COMPANY_NAME', 'RAW_RIR_DATA', 'RAW_RIR_DATA'],
                             [e.eventType for e in events])
            self.assertEqual(["1 ST JAMES'S SQUARE, LONDON, SW1Y 4PD, United Kingdom"], h.data('PHYSICAL_ADDRESS'))
            self.assertEqual(['BP AMOCO P.L.C.', 'THE BRITISH PETROLEUM COMPANY P.L.C.'], h.data('COMPANY_NAME'))
            # sfp_names picks officer names out of these
            self.assertEqual(['Possible full name: DAVID JOHN JACKSON', 'Possible full name: PAUL MILTON ANDERSON'],
                             h.data('RAW_RIR_DATA'))

            search, company = h.urls()
            self.assertIn('q=BP+P.L.C.%2A', search)
            self.assertIn('order=score', search)
            self.assertTrue(search.endswith('&api_token=k'))
            self.assertEqual('https://api.opencorporates.com/v0.4/companies/gb/00102498?api_token=k', company)

    def test_handleEvent_falls_back_to_search_result(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_opencorporates/search_bp.json'))
            h.route(COMPANY, text='', code=500)
            h.run('COMPANY_NAME', 'bp p.l.c.')

            self.assertEqual(["1 ST JAMES'S SQUARE, LONDON, SW1Y 4PD"], h.data('PHYSICAL_ADDRESS'))
            self.assertEqual(['BP AMOCO P.L.C.', 'THE BRITISH PETROLEUM COMPANY P.L.C.'], h.data('COMPANY_NAME'))
            self.assertEqual([], h.data('RAW_RIR_DATA'))

    def test_handleEvent_non_matching_names_emit_nothing(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_opencorporates/search_bp.json'))
            self.assertEqual([], h.run('COMPANY_NAME', 'Bank of Scotland'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_invalid_key_sets_errorState(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_opencorporates/error_401.json'), code=401)
            self.assertEqual([], h.run('COMPANY_NAME', 'BP P.L.C.'))
            self.assertTrue(h.module.errorState)
            h.run('COMPANY_NAME', 'Shell plc')
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_usage_limit_sets_errorState(self):
        # 403 is the documented rate-limit answer; the limits are per day and per month
        with self.harness() as h:
            h.route(SEARCH, text='{"error":{"message":"Rate limit exceeded"}}', code=403)
            self.assertEqual([], h.run('COMPANY_NAME', 'BP P.L.C.'))
            self.assertTrue(h.module.errorState)
            h.run('COMPANY_NAME', 'Shell plc')
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_malformed_or_not_found_emits_nothing(self):
        with self.harness() as h:
            h.route(SEARCH, text='{"results": ', times=1)
            h.route(SEARCH, text='{"results": []}', times=1)
            h.route(SEARCH, text='{"error":{"message":"Not found"}}', code=404, times=1)
            self.assertEqual([], h.run('COMPANY_NAME', 'BP P.L.C.'))
            self.assertEqual([], h.run('COMPANY_NAME', 'Shell plc'))
            self.assertEqual([], h.run('COMPANY_NAME', 'Unilever PLC'))
            self.assertEqual(3, len(h.requests))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_turkish_name_matches_regardless_of_case(self):
        search = {'results': {'companies': [{'company': {
            'name': 'KOÇ HOLDİNG ANONİM ŞİRKETİ', 'jurisdiction_code': 'tr', 'company_number': '20981',
            'registered_address_in_full': 'NAKKAŞTEPE AZİZBEY SOKAK NO:1, KUZGUNCUK, ÜSKÜDAR, İSTANBUL',
            'previous_names': [{'company_name': 'KOÇ HOLDİNG A.Ş.'}]}}]}}
        with self.harness() as h:
            h.route(SEARCH, json=search)
            h.route(r'companies/tr/20981\?', text='', code=404)
            h.run('COMPANY_NAME', 'Koç Holding Anonim Şirketi')

            self.assertIn('q=Ko%C3%A7+Holding+Anonim+%C5%9Eirketi%2A', h.urls()[0])
            self.assertEqual(['NAKKAŞTEPE AZİZBEY SOKAK NO:1, KUZGUNCUK, ÜSKÜDAR, İSTANBUL'], h.data('PHYSICAL_ADDRESS'))
            self.assertEqual(['KOÇ HOLDİNG A.Ş.'], h.data('COMPANY_NAME'))

    def test_normalizeName(self):
        self.assertEqual(sfp_opencorporates.normalizeName('KOÇ HOLDİNG A.Ş.'),
                         sfp_opencorporates.normalizeName('Koç  Holding A.Ş.'))
        self.assertEqual(sfp_opencorporates.normalizeName('TÜRK HAVA YOLLARI'),
                         sfp_opencorporates.normalizeName('Türk Hava Yolları'))
        self.assertNotEqual(sfp_opencorporates.normalizeName('BP P.L.C.'), sfp_opencorporates.normalizeName('BP PLC'))
        self.assertEqual('', sfp_opencorporates.normalizeName(None))
