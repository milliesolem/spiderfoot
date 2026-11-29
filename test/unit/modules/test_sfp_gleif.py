# Fixtures (GLEIF API v1, https://api.gleif.org/api/v1/), real responses captured 2026-11-29:
#   fixtures/sfp_gleif/autocompletions_gleif.json: autocompletions?field=fulltext&q=Global Legal Entity Identifier Foundation
#   fixtures/sfp_gleif/lei_record_gleif.json: lei-records/506700GE1G29325QX363, trimmed to the entity fields the
#       module reads (legalName is now {"name": ...}; it used to be {"value": ...}).
#   fixtures/sfp_gleif/autocompletions_thy.json: autocompletions?field=fulltext&q=TÜRK HAVA YOLLARI (UTF-8); the
#       fulltext search also returns a related foundation and two address strings.
#   fixtures/sfp_gleif/lei_record_thy.json: lei-records/789000EV8M3BL7ZPFB03, trimmed the same way.
#   fixtures/sfp_gleif/autocompletions_empty.json: autocompletions for a name with no match.
#   fixtures/sfp_gleif/lei_not_found.json: the HTTP 404 body for an unknown LEI.
import json
import unittest

from modules.sfp_gleif import sfp_gleif
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text

AUTOCOMPLETE = r'api\.gleif\.org/api/v1/autocompletions\?'
RECORD = r'api\.gleif\.org/api/v1/lei-records/'


class TestModuleGleif(unittest.TestCase):

    def test_opts(self):
        module = sfp_gleif()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_gleif()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_gleif()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_gleif()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_invalid_lei_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_gleif()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_gleif)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'LEI'
        event_data = 'invalid LEI'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def harness(self):
        return ModuleHarness(sfp_gleif, self.default_options, opts=dict(self.default_options),
                             target_value='gleif.org', target_type='INTERNET_NAME')

    def test_handleEvent_company_name(self):
        with self.harness() as h:
            h.route(AUTOCOMPLETE, text=fixture_text('sfp_gleif/autocompletions_gleif.json'))
            h.route(RECORD + '506700GE1G29325QX363$', text=fixture_text('sfp_gleif/lei_record_gleif.json'))
            h.route(RECORD + '875500ELOZEL05BVXV37$', text=fixture_text('sfp_gleif/lei_not_found.json'), code=404)
            events = h.run('COMPANY_NAME', 'Global Legal Entity Identifier Foundation')

            # The Singapore branch is the searched name plus a short suffix, so it is kept too
            self.assertEqual(['RAW_RIR_DATA', 'LEI', 'LEI', 'PHYSICAL_ADDRESS'],
                             [e.eventType for e in events])
            self.assertEqual(['506700GE1G29325QX363', '875500ELOZEL05BVXV37'], h.data('LEI'))
            self.assertEqual(json.loads(fixture_text('sfp_gleif/autocompletions_gleif.json'))['data'],
                             json.loads(h.data('RAW_RIR_DATA')[0]))
            # Legal and headquarters addresses are identical, so one address is reported
            self.assertEqual(['St. Alban-Vorstadt 12, Basel, CH-BS, CH, 4052'], h.data('PHYSICAL_ADDRESS'))
            # The legal name equals the searched name exactly, so it is not re-emitted
            self.assertEqual([], h.data('COMPANY_NAME'))

            lei = h.emitted('LEI')[0]
            self.assertIs(lei, h.emitted('PHYSICAL_ADDRESS')[0].sourceEvent)
            self.assertEqual('COMPANY_NAME', lei.sourceEvent.eventType)
            self.assertIn('field=fulltext', h.urls()[0])
            self.assertEqual({'Accept': 'application/vnd.api+json'}, h.requests[0]['headers'])

    def test_handleEvent_company_name_turkish(self):
        with self.harness() as h:
            h.route(AUTOCOMPLETE, text=fixture_text('sfp_gleif/autocompletions_thy.json'))
            h.route(RECORD + '789000EV8M3BL7ZPFB03$', text=fixture_text('sfp_gleif/lei_record_thy.json'))
            h.run('COMPANY_NAME', 'TÜRK HAVA YOLLARI')

            self.assertIn('q=T%C3%9CRK+HAVA+YOLLARI', h.urls()[0])
            # Only the airline: the staff foundation adds too many words, the address strings are not names
            self.assertEqual(['789000EV8M3BL7ZPFB03'], h.data('LEI'))
            self.assertEqual(['Türk Hava Yolları Anonim Ortaklığı'], h.data('COMPANY_NAME'))
            self.assertEqual([
                'Türk Hava Yolları Genel Yönetim Binası, Yeşilköy Mahallesi, Havaalanı Caddesi No: 3 / 1, Bakırköy, İstanbul, İSTANBUL, TR-34, TR, 34149',
                'Türk Hava Yolları Genel Yönetim Binası, Yeşilköy Mahallesi, Havaalanı Caddesi No: 3/1, Bakırköy, İstanbul, İSTANBUL, TR-34, TR, 34149',
            ], h.data('PHYSICAL_ADDRESS'))
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_lei(self):
        with self.harness() as h:
            h.route(RECORD + '506700GE1G29325QX363$', text=fixture_text('sfp_gleif/lei_record_gleif.json'))
            events = h.run('LEI', '506700GE1G29325QX363')

            # The input LEI is not echoed back
            self.assertEqual(['COMPANY_NAME', 'PHYSICAL_ADDRESS'], [e.eventType for e in events])
            self.assertEqual(['Global Legal Entity Identifier Foundation'], h.data('COMPANY_NAME'))
            self.assertEqual(['St. Alban-Vorstadt 12, Basel, CH-BS, CH, 4052'], h.data('PHYSICAL_ADDRESS'))
            self.assertEqual(['https://api.gleif.org/api/v1/lei-records/506700GE1G29325QX363'], h.urls())

    def test_handleEvent_lei_already_found_from_company_name_is_not_fetched_again(self):
        with self.harness() as h:
            h.route(AUTOCOMPLETE, text=fixture_text('sfp_gleif/autocompletions_thy.json'))
            h.route(RECORD, text=fixture_text('sfp_gleif/lei_record_thy.json'))
            h.run('COMPANY_NAME', 'TÜRK HAVA YOLLARI')
            lei = h.emitted('LEI')[0]
            h.module.handleEvent(lei)
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_ignores_own_company_names(self):
        with self.harness() as h:
            evt = SpiderFootEvent('COMPANY_NAME', 'Türk Hava Yolları Anonim Ortaklığı', 'sfp_gleif', h.root)
            h.module.handleEvent(evt)
            self.assertEqual([], h.requests)

    def test_handleEvent_no_autocompletions_emits_nothing(self):
        with self.harness() as h:
            h.route(AUTOCOMPLETE, text=fixture_text('sfp_gleif/autocompletions_empty.json'))
            self.assertEqual([], h.run('COMPANY_NAME', 'Intel 471'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_unrelated_autocompletions_emit_no_lei(self):
        with self.harness() as h:
            h.route(AUTOCOMPLETE, text=fixture_text('sfp_gleif/autocompletions_thy.json'))
            events = h.run('COMPANY_NAME', 'Yolları')
            self.assertEqual(['RAW_RIR_DATA'], [e.eventType for e in events])
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_unknown_lei_and_bad_json_emit_nothing(self):
        with self.harness() as h:
            h.route(RECORD + '506700GE1G29325QX363$', text='{"data": ', code=200)
            h.route(RECORD, text=fixture_text('sfp_gleif/lei_not_found.json'), code=404)
            self.assertEqual([], h.run('LEI', '506700GE1G29325QX363'))
            self.assertEqual([], h.run('LEI', '00000000000000000000'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rate_limited_emits_nothing(self):
        with self.harness() as h:
            h.route(AUTOCOMPLETE, text='{"errors":[{"status":"429","title":"Too Many Requests"}]}', code=429)
            self.assertEqual([], h.run('COMPANY_NAME', 'TÜRK HAVA YOLLARI'))

    def test_nameMatches(self):
        module = sfp_gleif()
        self.assertTrue(module.nameMatches('TÜRK HAVA YOLLARI', 'Türk Hava Yolları Anonim Ortaklığı'))
        self.assertTrue(module.nameMatches('Koç Holding', 'KOÇ HOLDİNG A.Ş.'))
        self.assertTrue(module.nameMatches('Google LLC', 'GOOGLE LLC'))
        self.assertFalse(module.nameMatches('Google LLC', 'C/O GOOGLE LLC'))
        self.assertFalse(module.nameMatches('Google LLC', 'GOOGLE ENERGY LLC'))
        self.assertFalse(module.nameMatches('TÜRK HAVA YOLLARI', 'TÜRK HAVA YOLLARI ANONİM ORTAKLIĞI PERSONELİ SOSYAL YARDIM VAKFI'))
        self.assertFalse(module.nameMatches('', 'GOOGLE LLC'))
        self.assertFalse(module.nameMatches('Google', None))
