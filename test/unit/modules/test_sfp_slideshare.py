# Fixtures:
#   fixtures/sfp_slideshare/client_challenge.html: real response of https://www.slideshare.net/linkedin captured
#       2026-11-29. Every slideshare.net URL (profiles, oEmbed, robots.txt) answers non-browser clients with this
#       JavaScript "Client Challenge" page, so no current profile page could be captured.
#   fixtures/sfp_slideshare/profile_legacy_meta.html: written by hand with the slideshare:name and
#       slideshare:location meta tags the module has always parsed (legacy markup, unverifiable today).
import unittest

from modules.sfp_slideshare import sfp_slideshare
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleSlideshare(unittest.TestCase):

    def test_opts(self):
        module = sfp_slideshare()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_slideshare()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_slideshare()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_slideshare()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_social_media_not_slideshare_profile_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_slideshare()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_slideshare)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'SOCIAL_MEDIA'
        event_data = 'Not SlideShare: example_username'
        event_module = 'example module'
        source_event = evt

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def harness(self):
        return ModuleHarness(sfp_slideshare, self.default_options, opts=dict(self.default_options),
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_profile_meta_reports_name_and_location(self):
        with self.harness() as h:
            h.route(r'^https://www\.slideshare\.net/spiderfoot$', text=fixture_text('sfp_slideshare/profile_legacy_meta.html'))
            h.run('SOCIAL_MEDIA', 'SlideShare: <SFURL>https://www.slideshare.net/spiderfoot</SFURL>')
            self.assertEqual(['Possible full name: SpiderFoot Project'], h.data('RAW_RIR_DATA'))
            self.assertEqual(['Malta'], h.data('GEOINFO'))

    def test_handleEvent_client_challenge_sets_errorState(self):
        with self.harness() as h:
            h.route(r'slideshare\.net/', text=fixture_text('sfp_slideshare/client_challenge.html'))
            self.assertEqual([], h.run('SOCIAL_MEDIA', 'SlideShare: <SFURL>https://www.slideshare.net/linkedin</SFURL>'))
            self.assertTrue(h.module.errorState)
            # No further requests once the challenge has been seen
            h.run('SOCIAL_MEDIA', 'SlideShare: <SFURL>https://www.slideshare.net/spiderfoot</SFURL>')
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_page_without_profile_meta_emits_nothing(self):
        with self.harness() as h:
            h.route(r'slideshare\.net/', text='<html><head><title>SlideShare</title></head></html>')
            self.assertEqual([], h.run('SOCIAL_MEDIA', 'SlideShare: <SFURL>https://www.slideshare.net/spiderfoot</SFURL>'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_http_error_emits_nothing(self):
        with self.harness() as h:
            h.route(r'slideshare\.net/', text=fixture_text('sfp_slideshare/profile_legacy_meta.html'), code=404)
            self.assertEqual([], h.run('SOCIAL_MEDIA', 'SlideShare: <SFURL>https://www.slideshare.net/spiderfoot</SFURL>'))

    def test_handleEvent_profile_url_variants_fetch_canonical_page_once(self):
        with self.harness() as h:
            h.route(r'^https://www\.slideshare\.net/spiderfoot$', text=fixture_text('sfp_slideshare/profile_legacy_meta.html'))
            h.run('SOCIAL_MEDIA', 'SlideShare: <SFURL>https://de.slideshare.net/spiderfoot?utm_source=x</SFURL>')
            h.run('SOCIAL_MEDIA', 'SlideShare: <SFURL>http://slideshare.net/spiderfoot/</SFURL>')
            self.assertEqual(['https://www.slideshare.net/spiderfoot'], h.urls())
            self.assertEqual(['Malta'], h.data('GEOINFO'))

    def test_handleEvent_other_network_is_ignored(self):
        with self.harness() as h:
            self.assertEqual([], h.run('SOCIAL_MEDIA', 'MySpace: <SFURL>https://www.slideshare.net/spiderfoot</SFURL>'))
            self.assertEqual([], h.requests)

    def test_handleEvent_off_site_url_is_not_fetched(self):
        with self.harness() as h:
            self.assertEqual([], h.run('SOCIAL_MEDIA', 'SlideShare: <SFURL>https://example.com/slideshare.net/spiderfoot</SFURL>'))
            self.assertEqual([], h.requests)
