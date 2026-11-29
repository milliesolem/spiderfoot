# Fixtures (test/unit/modules/fixtures/sfp_cookie/), captured 2026-11-29 through
# SpiderFoot.fetchUrl, so header names are lower case as sfp_spider passes them on
# in WEBSERVER_HTTPHEADERS (cookie values shortened, long CSP header trimmed):
#   github_headers.json - response headers of https://github.com/
#   google_headers.json - response headers of https://www.google.com/
import unittest

import json

from modules.sfp_cookie import sfp_cookie
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleCookie(unittest.TestCase):

    def test_opts(self):
        module = sfp_cookie()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_cookie()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_cookie()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_cookie()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_containing_cookie_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_cookie()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'TARGET_WEB_COOKIE'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = 'example cookie'
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_cookie)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'WEBSERVER_HTTPHEADERS'
        event_data = '{"cookie": "example cookie"}'
        event_module = 'sfp_spider'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        evt.actualSource = "https://spiderfoot.net/example"

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_not_containing_cookie_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_cookie()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_cookie)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'WEBSERVER_HTTPHEADERS'
        event_data = '{"not cookie": "example cookie"}'
        event_module = 'sfp_spider'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        evt.actualSource = "https://spiderfoot.net/example"

        result = module.handleEvent(evt)

        self.assertIsNone(result)


class TestModuleCookieHarness(unittest.TestCase):

    def headers(self, h, data, url, module='sfp_spider'):
        evt = h.event('WEBSERVER_HTTPHEADERS', data, module=module)
        evt.actualSource = url
        before = len(h.events)
        h.module.handleEvent(evt)
        return h.events[before:]

    def test_set_cookie_header_produces_one_event_per_cookie(self):
        with ModuleHarness(sfp_cookie, self.default_options, target_value='github.com') as h:
            events = self.headers(h, fixture_text('sfp_cookie/github_headers.json'), 'https://github.com/')
            self.assertEqual({'TARGET_WEB_COOKIE'}, h.types())
            self.assertEqual([
                '_gh_sess=QEQp0Zce%2BeJI0ZCiz6%2FkjxUcUpbypc7P20xSZPVfnCw%3D%3D; path=/; HttpOnly; secure; SameSite=Lax',
                '_octo=GH1.1.413454179.1795931508; expires=Mon, 29 Nov 2027 05:51:48 GMT; domain=.github.com; path=/; secure; SameSite=Lax',
                'logged_in=no; expires=Mon, 29 Nov 2027 05:51:48 GMT; domain=.github.com; path=/; HttpOnly; secure; SameSite=Lax',
            ], [e.data for e in events])
            self.assertEqual('WEBSERVER_HTTPHEADERS', events[0].sourceEvent.eventType)

    def test_expires_dates_with_dashes_are_not_split(self):
        with ModuleHarness(sfp_cookie, self.default_options, target_value='google.com') as h:
            self.headers(h, fixture_text('sfp_cookie/google_headers.json'), 'https://www.google.com/')
            self.assertEqual([
                'SEARCH_SAMESITE=CgQIsqIB; expires=Fri, 28-May-2027 05:51:48 GMT; path=/; domain=.google.com; SameSite=strict',
                'AEC=Aaa9EJr-dgQ67DVBjfOsru9dpQf8hCicrXhrruGE; expires=Fri, 28-May-2027 05:51:48 GMT; path=/; domain=.google.com; Secure; HttpOnly; SameSite=lax',
                '__Secure-ENID=CpMCCAISxQEBY3DFetD6cMuSVBh6dY8cfE4Z; expires=Wed, 29-Dec-2027 22:10:06 GMT; path=/; domain=.google.com; Secure; HttpOnly; SameSite=lax',
            ], h.data('TARGET_WEB_COOKIE'))

    def test_hackertarget_and_censys_header_shapes(self):
        with ModuleHarness(sfp_cookie, self.default_options, target_value='spiderfoot.net') as h:
            # sfp_hackertarget lower-cases names itself; Censys uses Set_Cookie with a list of values
            self.headers(h, json.dumps({'set-cookie': 'PHPSESSID=abc123; path=/'}), 'https://spiderfoot.net/')
            self.headers(h, json.dumps({'Set_Cookie': {'headers': ['lang=tr; Path=/']}}), 'https://www.spiderfoot.net/')
            self.assertEqual(['PHPSESSID=abc123; path=/', 'lang=tr; Path=/'], h.data('TARGET_WEB_COOKIE'))

    def test_headers_without_cookies_produce_nothing(self):
        data = json.loads(fixture_text('sfp_cookie/github_headers.json'))
        del data['set-cookie']
        with ModuleHarness(sfp_cookie, self.default_options, target_value='github.com') as h:
            self.assertEqual([], self.headers(h, json.dumps(data), 'https://github.com/'))

    def test_external_sites_are_ignored(self):
        with ModuleHarness(sfp_cookie, self.default_options, target_value='spiderfoot.net') as h:
            self.assertEqual([], self.headers(h, fixture_text('sfp_cookie/github_headers.json'), 'https://github.com/'))

    def test_malformed_headers_produce_nothing(self):
        with ModuleHarness(sfp_cookie, self.default_options, target_value='github.com') as h:
            self.assertEqual([], self.headers(h, 'not json', 'https://github.com/a'))
            self.assertEqual([], self.headers(h, '["set-cookie", "a=b"]', 'https://github.com/b'))
            self.assertEqual([], self.headers(h, '{"set-cookie": null}', 'https://github.com/c'))

    def test_same_url_is_only_processed_once(self):
        data = fixture_text('sfp_cookie/github_headers.json')
        with ModuleHarness(sfp_cookie, self.default_options, target_value='github.com') as h:
            self.headers(h, data, 'https://github.com/')
            self.assertEqual([], self.headers(h, data, 'https://github.com/'))
            self.assertEqual(3, len(h.emitted()))
