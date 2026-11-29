# Fixtures, real myspace.com pages captured 2026-11-29 and trimmed to the markup the module parses:
#   fixtures/sfp_myspace/search_people_tom.html: https://myspace.com/search/people?q=tom (first two people results)
#   fixtures/sfp_myspace/search_people_test_example.com.html: https://myspace.com/search/people?q=test%40example.com
#       (a fuzzy hit that does not carry the address)
#   fixtures/sfp_myspace/profile_tom.html: https://myspace.com/tom (head and the location block)
import unittest

from modules.sfp_myspace import sfp_myspace
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleMyspace(unittest.TestCase):

    def test_opts(self):
        module = sfp_myspace()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_myspace()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_myspace()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_myspace()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_social_media_not_myspace_profile_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_myspace()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_myspace)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'SOCIAL_MEDIA'
        event_data = 'Not MySpace: example_username'
        event_module = 'example module'
        source_event = evt

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def harness(self):
        return ModuleHarness(sfp_myspace, self.default_options, opts=dict(self.default_options),
                             target_value='example.com', target_type='INTERNET_NAME')

    def test_handleEvent_social_media_profile_reports_location(self):
        with self.harness() as h:
            h.route(r'^https://myspace\.com/tom$', text=fixture_text('sfp_myspace/profile_tom.html'))
            h.run('SOCIAL_MEDIA', 'MySpace: <SFURL>https://myspace.com/tom</SFURL>')
            self.assertEqual(['https://myspace.com/tom'], h.urls())
            self.assertEqual(['Los Angeles, CA'], h.data('GEOINFO'))
            self.assertEqual({'GEOINFO'}, h.types())

    def test_handleEvent_profile_without_location_emits_nothing(self):
        html = fixture_text('sfp_myspace/profile_tom.html').replace('data-display-text="Los Angeles, CA"', '')
        with self.harness() as h:
            h.route(r'myspace\.com/tom', text=html)
            self.assertEqual([], h.run('SOCIAL_MEDIA', 'MySpace: <SFURL>https://myspace.com/tom</SFURL>'))

    def test_handleEvent_profile_http_error_emits_nothing(self):
        with self.harness() as h:
            h.route(r'myspace\.com/tom', text=fixture_text('sfp_myspace/profile_tom.html'), code=404)
            self.assertEqual([], h.run('SOCIAL_MEDIA', 'MySpace: <SFURL>https://myspace.com/tom</SFURL>'))

    def test_handleEvent_profile_url_variants_fetch_canonical_page_once(self):
        with self.harness() as h:
            h.route(r'^https://myspace\.com/tom$', text=fixture_text('sfp_myspace/profile_tom.html'))
            # sfp_social keeps the query string; the same profile linked twice is fetched once
            h.run('SOCIAL_MEDIA', 'MySpace: <SFURL>https://www.myspace.com/tom?ref=footer</SFURL>')
            h.run('SOCIAL_MEDIA', 'MySpace: <SFURL>http://myspace.com/tom/</SFURL>')
            self.assertEqual(['https://myspace.com/tom'], h.urls())
            self.assertEqual(['Los Angeles, CA'], h.data('GEOINFO'))

    def test_handleEvent_social_media_off_site_url_is_not_fetched(self):
        with self.harness() as h:
            self.assertEqual([], h.run('SOCIAL_MEDIA', 'MySpace: <SFURL>https://evil.example.com/myspace.com/tom</SFURL>'))
            self.assertEqual([], h.requests)

    def test_handleEvent_email_matching_first_result_reports_profile(self):
        # Real search markup with the first result's display name set to the address
        html = fixture_text('sfp_myspace/search_people_tom.html').replace(
            '<a href="/tompetty">Tom Petty and the Heartbreakers</a></h6>',
            '<a href="/tompetty">Booking: tour+2026@example.com</a></h6>')
        with self.harness() as h:
            h.route(r'myspace\.com/search/people\?q=', text=html)
            h.run('EMAILADDR', 'tour+2026@example.com')
            # "+" must be escaped, or MySpace reads it as a space
            self.assertEqual(['https://myspace.com/search/people?q=tour%2B2026%40example.com'], h.urls())
            self.assertEqual(['MySpace: <SFURL>https://myspace.com/tompetty</SFURL>'], h.data('SOCIAL_MEDIA'))

    def test_handleEvent_email_regex_metacharacters_do_not_match_other_text(self):
        # Unescaped, the "." in a.b@example.com matched the "X" of aXb@example.com
        html = fixture_text('sfp_myspace/search_people_tom.html').replace(
            'Tom Petty and the Heartbreakers', 'Booking: aXb@example.com')
        with self.harness() as h:
            h.route(r'myspace\.com/search/people\?q=', text=html)
            self.assertEqual([], h.run('EMAILADDR', 'a.b@example.com'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_email_fuzzy_search_hit_is_not_reported(self):
        with self.harness() as h:
            h.route(r'myspace\.com/search/people\?q=', text=fixture_text('sfp_myspace/search_people_test_example.com.html'))
            self.assertEqual([], h.run('EMAILADDR', 'test@example.com'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_email_search_unreachable_emits_nothing(self):
        with self.harness() as h:
            self.assertEqual([], h.run('EMAILADDR', 'test@example.com'))
