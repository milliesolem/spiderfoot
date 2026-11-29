# Fixtures (test/unit/modules/fixtures/sfp_twitter/), captured 2026-11-29:
#   profile_XDevelopers.html  live https://x.com/XDevelopers page trimmed to its <title>, og:title and
#                             the two server-rendered user_result_by_screen_name payloads (verbatim)
#   profile_not_found.html    <title> of the live HTTP 404 page for a nonexistent account
import unittest

from modules.sfp_twitter import sfp_twitter
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleTwitter(unittest.TestCase):

    def test_opts(self):
        module = sfp_twitter()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_twitter()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_twitter()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_twitter()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_social_media_not_twitter_profile_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_twitter()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_twitter)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'SOCIAL_MEDIA'
        event_data = 'Not Twitter: example_username'
        event_module = 'example module'
        source_event = evt

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def harness(self):
        return ModuleHarness(sfp_twitter, self.default_options, opts=dict(self.default_options),
                             target_value='XDevelopers', target_type='USERNAME')

    def test_profile_page_yields_name_and_location(self):
        with self.harness() as h:
            h.route(r'^https://x\.com/XDevelopers$', text=fixture_text('sfp_twitter/profile_XDevelopers.html'))
            events = h.run('SOCIAL_MEDIA', 'Twitter: <SFURL>https://twitter.com/XDevelopers</SFURL>')

            self.assertEqual(['RAW_RIR_DATA', 'GEOINFO'], [e.eventType for e in events])
            self.assertEqual(['Possible full name: Developers'], h.data('RAW_RIR_DATA'))
            # XDevelopers really declares its location as "127.0.0.1".
            self.assertEqual(['127.0.0.1'], h.data('GEOINFO'))
            self.assertEqual(['https://x.com/XDevelopers'], h.urls())

    def test_og_title_is_the_fallback_for_the_name(self):
        page = ('<html><head><meta property="og:title" content="Jane &amp; Co (@janeco) on X"/></head>'
                '<body></body></html>')
        with self.harness() as h:
            h.route(r'x\.com/janeco$', text=page)
            h.run('SOCIAL_MEDIA', 'X: <SFURL>https://x.com/janeco/</SFURL>')
            self.assertEqual(['Possible full name: Jane & Co'], h.data('RAW_RIR_DATA'))
            self.assertEqual([], h.data('GEOINFO'))

    def test_hashbang_links_and_x_hosts_are_understood(self):
        module = sfp_twitter()
        self.assertEqual('jack', module.screenName('Twitter', 'https://twitter.com/#!/jack'))
        self.assertEqual('jack', module.screenName('Twitter', 'https://mobile.twitter.com/jack/status/20'))
        self.assertEqual('jack', module.screenName('X (Twitter)', 'https://x.com/jack'))
        self.assertIsNone(module.screenName('Twitter', 'https://x.com/home'))
        self.assertIsNone(module.screenName('Twitter', 'https://example.com/jack'))
        self.assertIsNone(module.screenName('Facebook', 'https://x.com/jack'))

    def test_unknown_profile_emits_nothing(self):
        with self.harness() as h:
            h.route(r'x\.com/', text=fixture_text('sfp_twitter/profile_not_found.html'), code=404)
            self.assertEqual([], h.run('SOCIAL_MEDIA', 'Twitter: <SFURL>https://twitter.com/qzxvnonexist9931</SFURL>'))

    def test_page_without_profile_data_emits_nothing(self):
        with self.harness() as h:
            h.route(r'x\.com/', text='<html><head><title>X</title></head><body>JavaScript is not available.</body></html>')
            self.assertEqual([], h.run('SOCIAL_MEDIA', 'Twitter: <SFURL>https://twitter.com/someone</SFURL>'))

    def test_same_account_is_fetched_once(self):
        with self.harness() as h:
            h.route(r'x\.com/', text=fixture_text('sfp_twitter/profile_XDevelopers.html'))
            h.run('SOCIAL_MEDIA', 'Twitter: <SFURL>https://twitter.com/XDevelopers</SFURL>')
            h.run('SOCIAL_MEDIA', 'X: <SFURL>https://x.com/xdevelopers</SFURL>')
            self.assertEqual(1, len(h.requests))

    def test_payload_without_screen_name_is_ignored(self):
        payload = '{"data":{"user_result_by_screen_name":{"result":{"__typename":"User","core":{"screen_name":null,"name":"Wrong"}}}}}'
        page = ('<script>window.x={value:"' + payload.replace('"', '\\"') + '"}</script>'
                '<meta property="og:title" content="Jane Example (@janeco) on X"/>')
        with self.harness() as h:
            h.route(r'x\.com/janeco$', text=page)
            h.run('SOCIAL_MEDIA', 'Twitter: <SFURL>https://x.com/janeco</SFURL>')
            self.assertEqual(['Possible full name: Jane Example'], h.data('RAW_RIR_DATA'))
