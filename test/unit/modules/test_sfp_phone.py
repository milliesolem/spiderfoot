# Fixtures (test/unit/modules/fixtures/sfp_phone/):
#   web_content.html - snippets captured 2026-11-29: the schema.org telephone
#   of https://www.hurriyet.com.tr/ (Hurriyet's published switchboard) and the
#   tel: link plus Next.js payload of https://www.intel471.com/ (where
#   spiderfoot.net now redirects), which carry the same number twice.
# Carrier names come from the libphonenumber data bundled with the
# phonenumbers package (8.13.55 in the venv), no network involved.
import unittest

from modules.sfp_phone import sfp_phone
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModulePhone(unittest.TestCase):

    def test_opts(self):
        module = sfp_phone()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_phone()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_phone()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_phone()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_domain_whois_event_data_containing_phone_string_should_create_phone_number_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_phone()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'PHONE_NUMBER'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "+12025550111"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_phone)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'DOMAIN_WHOIS'
        event_data = 'example data +1 202 555 0111 example data'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_domain_whois_event_data_not_containing_phone_string_should_not_create_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_phone()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_phone)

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

    def test_handleEvent_phone_number_event_data_containing_phone_string_should_return_provider_telco_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_phone()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'PROVIDER_TELCO'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "Swisscom"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_phone)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'PHONE_NUMBER'
        event_data = '+41798765432'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_web_content_emits_each_international_number_once(self):
        with ModuleHarness(sfp_phone, self.default_options) as h:
            events = h.run('TARGET_WEB_CONTENT', fixture_text('sfp_phone/web_content.html'))

            self.assertEqual(['PHONE_NUMBER', 'PHONE_NUMBER'], [e.eventType for e in events])
            self.assertEqual(['+902126770000', '+18008331471'], h.data('PHONE_NUMBER'))

    def test_handleEvent_nationally_formatted_numbers_and_decimals_are_not_numbers(self):
        # Without a +country prefix no region can be assumed; the dotted
        # decimals become dash-separated digit runs that must not match.
        content = '<p>Tel: (0212) 677 00 00</p><span data-v="2.8.2.2.2.3.1.2.4.6">0.0494137 4.13978</span>'
        with ModuleHarness(sfp_phone, self.default_options) as h:
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', content))

    def test_handleEvent_turkish_mobile_number_returns_carrier(self):
        with ModuleHarness(sfp_phone, self.default_options) as h:
            events = h.run('PHONE_NUMBER', '+905321234567')
            self.assertEqual([('PROVIDER_TELCO', 'Turkcell')], [(e.eventType, e.data) for e in events])

    def test_handleEvent_landline_or_invalid_number_returns_no_carrier(self):
        with ModuleHarness(sfp_phone, self.default_options) as h:
            self.assertEqual([], h.run('PHONE_NUMBER', '+902126770000'))
            self.assertEqual([], h.run('PHONE_NUMBER', 'not a number'))
