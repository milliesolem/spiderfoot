# Fixtures (test/unit/modules/fixtures/sfp_countryname/), captured 2026-11-29:
#   whois_github.com.txt - whois.markmonitor.com answer for github.com ("Registrant Country: US")
#   ip-api_geo.json - http://ip-api.com/json/<ip> for 1.1.1.1, 195.175.39.39 and 193.17.47.1;
#     the tests join city, region and country the way GEOINFO producers
#     (sfp_fraudguard, sfp_focsec, sfp_jsonwhoiscom...) do, country last.
import unittest

from modules.sfp_countryname import sfp_countryname
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text


class TestModuleCountryName(unittest.TestCase):

    def test_opts(self):
        module = sfp_countryname()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_countryname()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_countryname()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_countryname()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_phone_number_event_data_containing_countrycode_should_create_country_name_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_countryname()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'COUNTRY_NAME'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "United States"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_countryname)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'PHONE_NUMBER'
        event_data = '+12345678901'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_domain_whois_event_data_containing_countryname_string_should_create_country_name_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_countryname()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'COUNTRY_NAME'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "United States"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_countryname)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'DOMAIN_WHOIS'
        event_data = 'example data 123 Fake St, Fakeville, "United States" example data'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_domain_whois_event_data_not_containing_countryname_string_should_not_create_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_countryname()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_countryname)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'DOMAIN_WHOIS'
        event_data = 'example data'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)


class TestModuleCountryNameHarness(unittest.TestCase):

    def test_whois_country_field(self):
        with ModuleHarness(sfp_countryname, self.default_options, target_value='github.com') as h:
            evt = h.event('DOMAIN_WHOIS', fixture_text('sfp_countryname/whois_github.com.txt'))
            evt.moduleDataSource = 'whois.markmonitor.com'
            h.module.handleEvent(evt)
            self.assertEqual(['United States'], h.data('COUNTRY_NAME'))
            self.assertEqual('whois.markmonitor.com', h.emitted()[0].moduleDataSource)

    def test_ripe_style_country_field(self):
        with ModuleHarness(sfp_countryname, self.default_options) as h:
            h.run('DOMAIN_WHOIS', 'org-name:       Example Ltd\ncountry:        TR\nsource:         RIPE\n')
            self.assertEqual(['Turkey'], h.data('COUNTRY_NAME'))

    def test_geoinfo_with_country_name_last(self):
        expected = ['Australia', 'Turkey', 'Czech Republic']
        with ModuleHarness(sfp_countryname, self.default_options) as h:
            for geo in fixture_json('sfp_countryname/ip-api_geo.json'):
                h.run('GEOINFO', ', '.join([geo['city'], geo['regionName'], geo['country']]))
            # "Czechia" (ip-api.com today) maps to the name SpiderFoot uses elsewhere
            self.assertEqual(expected, h.data('COUNTRY_NAME'))

    def test_physical_address_with_long_form_country(self):
        with ModuleHarness(sfp_countryname, self.default_options) as h:
            h.run('PHYSICAL_ADDRESS', 'Atatürk Bulvarı No:1, 06100 Çankaya/Ankara, Türkiye')
            h.run('PHYSICAL_ADDRESS', '1600 Amphitheatre Parkway, Mountain View, CA 94043, United States of America')
            self.assertEqual(['Turkey', 'United States'], h.data('COUNTRY_NAME'))

    def test_geoinfo_with_geolocation_database_country_names(self):
        # MaxMind-style English names put a word before the short name
        with ModuleHarness(sfp_countryname, self.default_options) as h:
            h.run('GEOINFO', 'Amsterdam, North Holland, The Netherlands')
            h.run('GEOINFO', 'Vilnius, Vilnius, Republic of Lithuania')
            h.run('GEOINFO', 'Amman, Amman Governorate, Hashemite Kingdom of Jordan')
            self.assertEqual(['Netherlands', 'Lithuania', 'Jordan'], h.data('COUNTRY_NAME'))

    def test_turkish_upper_case_and_slash_separated_addresses(self):
        with ModuleHarness(sfp_countryname, self.default_options) as h:
            # Dotted capital I (U+0130), as in Turkish official addresses
            self.assertEqual(['Turkey'], [e.data for e in h.run(
                'PHYSICAL_ADDRESS', 'Kızılay Mah. Atatürk Bulvarı No:1, Çankaya / ANKARA / TÜRKİYE')])
            self.assertEqual(['Turkey'], [e.data for e in h.run('GEOINFO', 'Mamak/Ankara/Turkey')])
            self.assertEqual(['Turkey'], [e.data for e in h.run('DOMAIN_WHOIS', 'Registrant Country: TÜRKİYE\n')])

    def test_ripe_country_field_with_comment(self):
        with ModuleHarness(sfp_countryname, self.default_options) as h:
            h.run('DOMAIN_WHOIS', 'inetnum:        195.175.0.0 - 195.175.255.255\ncountry:        TR # Turkey\n')
            self.assertEqual(['Turkey'], h.data('COUNTRY_NAME'))

    def test_country_names_inside_other_names_are_ignored(self):
        with ModuleHarness(sfp_countryname, self.default_options) as h:
            self.assertEqual([], h.run('PHYSICAL_ADDRESS', '1 Main St, Newark, New Jersey 07102'))
            self.assertEqual([], h.run('GEOINFO', 'Ashburn, Virginia, US'))

    def test_phone_numbers_in_shared_calling_codes(self):
        with ModuleHarness(sfp_countryname, self.default_options) as h:
            for number in ['+14165550123', '+12025550123', '+77012345678', '+902125551234']:
                h.run('PHONE_NUMBER', number)
            self.assertEqual(['Canada', 'United States', 'Kazakhstan', 'Turkey'], h.data('COUNTRY_NAME'))

    def test_invalid_phone_number_produces_nothing(self):
        with ModuleHarness(sfp_countryname, self.default_options) as h:
            self.assertEqual([], h.run('PHONE_NUMBER', 'not a number'))

    def test_domain_tld(self):
        with ModuleHarness(sfp_countryname, self.default_options) as h:
            for domain in ['turkiye.gov.tr', 'bbc.co.uk', 'spiderfoot.net']:
                h.run('DOMAIN_NAME', domain)
            self.assertEqual(['Turkey', 'United Kingdom', 'United States'], h.data('COUNTRY_NAME'))

    def test_only_the_top_level_label_is_used(self):
        with ModuleHarness(sfp_countryname, self.default_options) as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'de.example.xyz'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'my.example.app'))

    def test_noncountrytld_option(self):
        with ModuleHarness(sfp_countryname, self.default_options, opts={'noncountrytld': False}) as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertEqual(['Turkey'], [e.data for e in h.run('DOMAIN_NAME', 'turkiye.gov.tr')])

    def test_affiliate_and_similar_domain_options(self):
        with ModuleHarness(sfp_countryname, self.default_options) as h:
            self.assertEqual([], h.run('SIMILARDOMAIN', 'spiderfoot.de'))
            self.assertEqual(['Germany'], [e.data for e in h.run('AFFILIATE_DOMAIN_NAME', 'spiderfoot.de')])
        with ModuleHarness(sfp_countryname, self.default_options, opts={'affiliate': False, 'similardomain': True}) as h:
            self.assertEqual([], h.run('AFFILIATE_DOMAIN_NAME', 'spiderfoot.de'))
            self.assertEqual(['Germany'], [e.data for e in h.run('SIMILARDOMAIN', 'spiderfoot.de')])

    def test_iban_country(self):
        with ModuleHarness(sfp_countryname, self.default_options) as h:
            h.run('IBAN_NUMBER', 'TR330006100519786457841326')
            self.assertEqual(['Turkey'], h.data('COUNTRY_NAME'))

    def test_same_data_is_only_checked_once(self):
        with ModuleHarness(sfp_countryname, self.default_options) as h:
            h.run('GEOINFO', 'Mamak, Ankara, Turkey')
            self.assertEqual([], h.run('GEOINFO', 'Mamak, Ankara, Turkey'))
