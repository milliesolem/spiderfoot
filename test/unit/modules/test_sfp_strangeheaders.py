# Fixtures (test/unit/modules/fixtures/sfp_strangeheaders/):
#   intel471_headers.json, mozilla_headers.json, wireshark_headers.json -
#   response headers of https://www.intel471.com/ (where spiderfoot.net
#   redirects), https://www.mozilla.org/en-US/ and https://www.wireshark.org/
#   captured with curl on 2026-11-29 (Date removed), in the lower-cased JSON
#   shape sfp_spider emits. The old 2013 header list reported standard
#   headers such as Permissions-Policy, Referrer-Policy, NEL and Report-To.
import json

import unittest

from modules.sfp_strangeheaders import sfp_strangeheaders
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


def _headers(h, data, url, module='sfp_spider'):
    evt = h.event('WEBSERVER_HTTPHEADERS', data, module=module)
    evt.actualSource = url
    before = len(h.events)
    h.module.handleEvent(evt)
    return h.events[before:]


class TestModuleStrangeHeaders(unittest.TestCase):

    def test_opts(self):
        module = sfp_strangeheaders()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_strangeheaders()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_strangeheaders()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_strangeheaders()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_containing_unusual_header_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_strangeheaders()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'WEBSERVER_STRANGEHEADER'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = 'unusual header: example header value'
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_strangeheaders)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'WEBSERVER_HTTPHEADERS'
        event_data = '{"unusual header": "example header value"}'
        event_module = 'sfp_spider'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        evt.actualSource = "https://spiderfoot.net/example"

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_not_containing_unusual_header_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_strangeheaders()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_strangeheaders)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'WEBSERVER_HTTPHEADERS'
        event_data = '{"server": "example server"}'
        event_module = 'sfp_spider'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        evt.actualSource = "https://spiderfoot.net/example"

        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def test_handleEvent_vercel_headers_report_only_non_standard_headers(self):
        with ModuleHarness(sfp_strangeheaders, self.default_options, target_value='intel471.com', target_type='INTERNET_NAME') as h:
            events = _headers(h, fixture_text('sfp_strangeheaders/intel471_headers.json'), 'https://www.intel471.com/')

            self.assertEqual({'WEBSERVER_STRANGEHEADER'}, {e.eventType for e in events})
            self.assertEqual([
                'x-matched-path: /',
                'x-nextjs-prerender: 1',
                'x-nextjs-stale-time: 300',
                'x-vercel-cache: HIT',
                'x-vercel-id: arn1::iad1::j2kgj-1795931548275-905f3c16791f',
            ], h.data('WEBSERVER_STRANGEHEADER'))

    def test_handleEvent_cdn_headers_are_strange_but_modern_standard_headers_are_not(self):
        with ModuleHarness(sfp_strangeheaders, self.default_options, target_value='mozilla.org') as h:
            _headers(h, fixture_text('sfp_strangeheaders/mozilla_headers.json'), 'https://www.mozilla.org/en-US/')
            self.assertEqual([
                'x-backend-server: bedrock-654dcdd69-wz47r.gcp-eu-west1',
                'x-clacks-overhead: GNU Terry Pratchett',
                'x-served-by: cache-bma-essb1270021-BMA, cache-bma-essb1270021-BMA, cache-bma-essb1270045-BMA',
                'x-cache: MISS, HIT',
                'x-cache-hits: 0, 1',
                'x-timer: S1795931564.824924,VS0,VE1',
            ], h.data('WEBSERVER_STRANGEHEADER'))

        with ModuleHarness(sfp_strangeheaders, self.default_options, target_value='wireshark.org') as h:
            _headers(h, fixture_text('sfp_strangeheaders/wireshark_headers.json'), 'https://www.wireshark.org/')
            self.assertEqual(
                ['x-slogan: Go deep.', 'cf-cache-status: HIT', 'cf-ray: a61f5a2cafdf3b91-HEL'],
                h.data('WEBSERVER_STRANGEHEADER')
            )

    def test_handleEvent_malformed_or_non_object_headers_emit_nothing(self):
        with ModuleHarness(sfp_strangeheaders, self.default_options) as h:
            self.assertEqual([], _headers(h, '{"server": "nginx"', 'https://spiderfoot.net/a'))
            self.assertEqual([], _headers(h, json.dumps(['x-odd', 'value']), 'https://spiderfoot.net/b'))
            self.assertEqual([], _headers(h, '{"x-odd": "1"}', None))

    def test_handleEvent_headers_from_external_site_or_already_seen_url_are_ignored(self):
        with ModuleHarness(sfp_strangeheaders, self.default_options) as h:
            self.assertEqual([], _headers(h, '{"x-odd": "1"}', 'https://www.intel471.com/'))
            self.assertEqual(1, len(_headers(h, '{"x-odd": "1"}', 'https://spiderfoot.net/')))
            self.assertEqual([], _headers(h, '{"x-odd": "2"}', 'https://spiderfoot.net/'))
