# Fixtures (test/unit/modules/fixtures/sfp_base64/):
#   linked_urls.txt - constructed 2026-11-29: LINKED_URL_INTERNAL values in the
#   shapes sites use today (percent-encoded padding in a redirect parameter, a
#   path segment, an OAuth state parameter, URL-safe base64 and a binary token).
import unittest

from modules.sfp_base64 import sfp_base64
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleBase64(unittest.TestCase):

    def test_opts(self):
        module = sfp_base64()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_base64()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_base64()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_base64()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_url_containing_base64_string_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_base64()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'BASE64_DATA'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "U3BpZGVyRm9vdA== (SpiderFoot)"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_base64)

        event_type = 'ROOT'
        event_data = 'https://spiderfoot.net/path?param=example%20data%20U3BpZGVyRm9vdA%3d%3d%20example%20data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_not_containing_base64_string_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_base64()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_base64)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)

        self.assertIsNone(result)


class TestModuleBase64Harness(unittest.TestCase):

    def urls(self):
        return fixture_text('sfp_base64/linked_urls.txt').split()

    def test_fixture_urls_decode_to_text(self):
        with ModuleHarness(sfp_base64, self.default_options) as h:
            for url in self.urls():
                h.run('LINKED_URL_INTERNAL', url)

            self.assertEqual({'BASE64_DATA'}, h.types())
            self.assertEqual([
                'aHR0cHM6Ly93d3cuc3BpZGVyZm9vdC5uZXQvZG9jdW1lbnRhdGlvbi8= (https://www.spiderfoot.net/documentation/)',
                'U3BpZGVyRm9vdCA0LjAuMA== (SpiderFoot 4.0.0)',
                'eyJyZXR1cm5UbyI6Ii9hY2NvdW50In0= ({"returnTo":"/account"})',
                'eyJuZXh0IjoiL2E_Yj1jIn0= ({"next":"/a?b=c"})',
                'QWxhZGRpbjpvcGVuIHNlc2FtZQ== (Aladdin:open sesame)',
            ], h.data('BASE64_DATA'))
            self.assertEqual([], h.requests)

    def test_event_is_parented_to_the_url(self):
        with ModuleHarness(sfp_base64, self.default_options) as h:
            url = self.urls()[1]
            events = h.run('LINKED_URL_INTERNAL', url)
            self.assertEqual(1, len(events))
            self.assertEqual(url, events[0].sourceEvent.data)

    def test_binary_token_and_plain_parameters_are_ignored(self):
        with ModuleHarness(sfp_base64, self.default_options) as h:
            # Decodes to bytes 0x00-0x0f, not text
            self.assertEqual([], h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/track?sid=AAECAwQFBgcICQoLDA0ODw=='))
            self.assertEqual([], h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/blog/page/2?sort=date&order=desc'))
            # Too short for the default minimum length
            self.assertEqual([], h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/?q=SGk='))

    def test_minlength_option(self):
        with ModuleHarness(sfp_base64, self.default_options, opts={'minlength': 30}) as h:
            for url in self.urls():
                h.run('LINKED_URL_INTERNAL', url)
            self.assertEqual(['aHR0cHM6Ly93d3cuc3BpZGVyZm9vdC5uZXQvZG9jdW1lbnRhdGlvbi8= (https://www.spiderfoot.net/documentation/)',
                              'eyJyZXR1cm5UbyI6Ii9hY2NvdW50In0= ({"returnTo":"/account"})'], h.data('BASE64_DATA'))

    def test_same_string_twice_in_one_url_is_reported_once(self):
        with ModuleHarness(sfp_base64, self.default_options) as h:
            h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/a?x=U3BpZGVyRm9vdCA0LjAuMA==&y=U3BpZGVyRm9vdCA0LjAuMA==')
            self.assertEqual(['U3BpZGVyRm9vdCA0LjAuMA== (SpiderFoot 4.0.0)'], h.data('BASE64_DATA'))
