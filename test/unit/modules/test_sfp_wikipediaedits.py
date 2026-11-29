# Fixtures (test/unit/modules/fixtures/sfp_wikipediaedits/), captured 2026-11-29:
#   usercontribs_8.8.8.8.json  live reply of en.wikipedia.org/w/api.php
#                              ?action=query&list=usercontribs&ucuser=8.8.8.8 (formatversion=2)
#   usercontribs_error.json    live "baduser" error reply for ucuser=[bad] (servedby removed)
import unittest

from modules.sfp_wikipediaedits import sfp_wikipediaedits
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

API = r'en\.wikipedia\.org/w/api\.php\?action=query&list=usercontribs'


class TestModulewikipediaedits(unittest.TestCase):

    def test_opts(self):
        module = sfp_wikipediaedits()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_wikipediaedits()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_wikipediaedits()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_wikipediaedits()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_wikipediaedits, self.default_options,
                             opts=dict(self.default_options, **opts),
                             target_value='8.8.8.8', target_type='IP_ADDRESS')

    def test_ip_contributions_become_page_edit_links(self):
        with self.harness(days_limit="0") as h:
            h.route(API, json=fixture_json('sfp_wikipediaedits/usercontribs_8.8.8.8.json'))
            events = h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual(['WIKIPEDIA_PAGE_EDIT', 'WIKIPEDIA_PAGE_EDIT'], [e.eventType for e in events])
            self.assertEqual([
                'https://en.wikipedia.org/w/index.php?title=Fractal_tree_index&diff=615410989',
                'https://en.wikipedia.org/w/index.php?title=Wikipedia:VisualEditor/Feedback&diff=572188521',
            ], h.data('WIKIPEDIA_PAGE_EDIT'))
            self.assertIn('ucuser=8.8.8.8', h.urls()[0])
            self.assertNotIn('ucend=', h.urls()[0])
            self.assertEqual('SpiderFoot', h.requests[0]['useragent'])

    def test_days_limit_bounds_the_listing_with_ucend(self):
        with self.harness(days_limit="365") as h:
            h.route(API, json={'batchcomplete': True, 'query': {'usercontribs': []}})
            self.assertEqual([], h.run('USERNAME', 'Example User'))
            url = h.urls()[0]
            self.assertIn('ucuser=Example+User', url)
            self.assertRegex(url, r'ucend=\d{4}-\d{2}-\d{2}T\d{2}%3A\d{2}%3A\d{2}Z')
            # feedcontributions' year/month meant "this date and earlier"; it must not come back.
            self.assertNotIn('feedcontributions', url)

    def test_api_error_emits_nothing(self):
        with self.harness(days_limit="0") as h:
            h.route(API, json=fixture_json('sfp_wikipediaedits/usercontribs_error.json'))
            self.assertEqual([], h.run('USERNAME', '[bad]'))

    def test_http_error_and_malformed_json_emit_nothing(self):
        with self.harness(days_limit="0") as h:
            h.route(API, text='Service Unavailable', code=503, times=1)
            h.route(API, text='{"query": ', code=200, times=1)
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
            self.assertEqual(2, len(h.requests))

    def test_pipe_in_username_is_not_queried(self):
        with self.harness() as h:
            self.assertEqual([], h.run('USERNAME', 'alice|bob'))
            self.assertEqual([], h.requests)

    def test_same_value_is_only_queried_once(self):
        with self.harness(days_limit="0") as h:
            h.route(API, json=fixture_json('sfp_wikipediaedits/usercontribs_8.8.8.8.json'))
            h.run('IP_ADDRESS', '8.8.8.8')
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertEqual(1, len(h.requests))

    def test_non_object_json_emits_nothing(self):
        with self.harness(days_limit="0") as h:
            h.route(API, text='[]', times=1)
            h.route(API, json={'batchcomplete': True, 'query': None})
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
            self.assertEqual(2, len(h.requests))
