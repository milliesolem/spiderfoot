# Fixtures (test/unit/modules/fixtures/sfp_names/):
#   about_page.html - synthetic "about us" page (written 2026-11-29) with
#   Turkish, Polish and English names. Before the 2026-11 repair the name
#   regex held U+FFFD placeholders where accented letters were intended, so
#   of these only "Steve Micallef" was found.
import importlib
import unittest
from pathlib import Path


from modules.sfp_names import RAW_RIR_SOURCES, sfp_names
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


def _web_content(h, content, url, module='sfp_spider'):
    evt = h.event('TARGET_WEB_CONTENT', content, module=module)
    evt.actualSource = url
    before = len(h.events)
    h.module.handleEvent(evt)
    return h.events[before:]


class TestModuleNames(unittest.TestCase):

    def test_opts(self):
        module = sfp_names()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_names()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_names()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_names()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_email_address_containing_human_names_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_names()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'HUMAN_NAME'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "Firstname Lastname"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_names)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'EMAILADDR'
        event_data = 'firstname.lastname@spiderfoot.net'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_email_address_containing_human_names_containing_numbers_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_names()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_names)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'EMAILADDR'
        event_data = 'firstname.lastname1@spiderfoot.net'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def test_handleEvent_event_data_email_address_not_containing_names_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_names()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_names)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'EMAILADDR'
        event_data = 'lastname@spiderfoot.net'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def test_handleEvent_web_content_finds_names_with_diacritics(self):
        with ModuleHarness(sfp_names, self.default_options) as h:
            events = _web_content(h, fixture_text('sfp_names/about_page.html'), 'https://spiderfoot.net/about/')

            self.assertEqual({'HUMAN_NAME'}, {e.eventType for e in events})
            self.assertEqual(
                ['Ayşe Yılmaz', 'Mehmet Öztürk', 'Çağla Şahin', 'Łukasz Kowalczyk', 'Steve Micallef'],
                h.data('HUMAN_NAME')
            )

    def test_handleEvent_web_content_without_names_emits_nothing(self):
        with ModuleHarness(sfp_names, self.default_options) as h:
            content = '<p>Contact our Sales Department or read the Privacy Policy for More Information.</p>'
            self.assertEqual([], _web_content(h, content, 'https://spiderfoot.net/'))

    def test_handleEvent_web_content_from_javascript_or_css_is_ignored(self):
        content = fixture_text('sfp_names/about_page.html')
        with ModuleHarness(sfp_names, self.default_options) as h:
            self.assertEqual([], _web_content(h, content, 'https://spiderfoot.net/static/app.min.js?v=3'))
            self.assertEqual([], _web_content(h, content, 'https://spiderfoot.net/static/site.css'))

    def test_handleEvent_web_content_from_jsp_page_is_not_mistaken_for_javascript(self):
        with ModuleHarness(sfp_names, self.default_options) as h:
            events = _web_content(h, '<p>Steve Micallef</p>', 'https://spiderfoot.net/catalog/view.jsp')
            self.assertEqual(['Steve Micallef'], [e.data for e in events])

    def test_handleEvent_raw_rir_data_from_untrusted_module_is_ignored(self):
        with ModuleHarness(sfp_names, self.default_options) as h:
            evt = h.event('RAW_RIR_DATA', '{"name": "Steve Micallef"}', module='sfp_untrusted')
            h.module.handleEvent(evt)
            self.assertEqual([], h.emitted())

            evt = h.event('RAW_RIR_DATA', '{"name": "Steve Micallef"}', module='sfp_github')
            h.module.handleEvent(evt)
            self.assertEqual(['Steve Micallef'], h.data('HUMAN_NAME'))

    def test_trusted_raw_rir_data_sources_are_existing_modules(self):
        # sfp_emailcrawlr was listed here after the module was removed.
        modules = Path(__file__).resolve().parents[3] / 'modules'
        for name in sorted(RAW_RIR_SOURCES):
            with self.subTest(module=name):
                self.assertTrue((modules / f"{name}.py").is_file())
                self.assertIn('RAW_RIR_DATA', importlib.import_module(f"modules.{name}").__dict__[name]().producedEvents())
