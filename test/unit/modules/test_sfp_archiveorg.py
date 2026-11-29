# Fixtures (sfp_archiveorg/), captured 2026-11-29 from the Wayback Availability API:
#   available_robots_txt.json - real reply of
#       https://archive.org/wayback/available?url=https://www.spiderfoot.net/robots.txt&timestamp=20261030
#   available_none.json       - real reply for a URL that was never archived.
import unittest


from modules.sfp_archiveorg import sfp_archiveorg
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

API = r'^https://archive\.org/wayback/available\?url='


class TestModuleArchiveorg(unittest.TestCase):

    def test_opts(self):
        module = sfp_archiveorg()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_archiveorg()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_archiveorg()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_archiveorg()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_archiveorg, self.default_options,
                             opts={**self.default_options, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_should_emit_historic_snapshot(self):
        with self.harness() as h:
            h.route(API + r'https%3A%2F%2Fwww\.spiderfoot\.net%2Frobots\.txt&timestamp=\d{8}$',
                    json=fixture_json('sfp_archiveorg/available_robots_txt.json'))
            h.run('INTERESTING_FILE', 'https://www.spiderfoot.net/robots.txt')

            # Three look-back dates (30,60,90 days) share the same closest snapshot.
            self.assertEqual(3, len(h.requests))
            self.assertEqual(['http://web.archive.org/web/20251121090505/https://www.spiderfoot.net/robots.txt'],
                             h.data('INTERESTING_FILE_HISTORIC'))
            self.assertEqual({'INTERESTING_FILE_HISTORIC'}, h.types())

    def test_handleEvent_url_query_string_is_encoded(self):
        with self.harness(formpages=True, farback='30') as h:
            h.route(API, json=fixture_json('sfp_archiveorg/available_none.json'))
            self.assertEqual([], h.run('URL_FORM', 'https://www.spiderfoot.net/login.php?next=/a&x=1'))
            self.assertIn('url=https%3A%2F%2Fwww.spiderfoot.net%2Flogin.php%3Fnext%3D%2Fa%26x%3D1&timestamp=',
                          h.urls()[0])

    def test_handleEvent_disabled_event_type_makes_no_request(self):
        with self.harness(formpages=False) as h:
            self.assertEqual([], h.run('URL_FORM', 'https://www.spiderfoot.net/login.php'))
            self.assertEqual([], h.requests)

    def test_handleEvent_not_archived_should_emit_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_archiveorg/available_none.json'))
            self.assertEqual([], h.run('URL_PASSWORD', 'https://nonexistent-zz9.spiderfoot.net/secret.zip'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_unavailable_snapshot_should_emit_nothing(self):
        closest = {'archived_snapshots': {'closest': {'available': False, 'status': '200',
                                                      'url': 'http://web.archive.org/web/2020/https://spiderfoot.net/x'}}}
        with self.harness(farback='30') as h:
            h.route(API, json=closest)
            self.assertEqual([], h.run('INTERESTING_FILE', 'https://spiderfoot.net/x'))

    def test_handleEvent_malformed_json_should_emit_nothing(self):
        with self.harness(farback='30') as h:
            h.route(API, text='<html>Internal error</html>')
            self.assertEqual([], h.run('INTERESTING_FILE', 'https://spiderfoot.net/x'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rate_limited_should_set_errorState(self):
        with self.harness() as h:
            h.route(API, code=429, text='Too Many Requests')
            self.assertEqual([], h.run('INTERESTING_FILE', 'https://spiderfoot.net/x'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_rate_limited_without_body_should_set_errorState(self):
        with self.harness() as h:
            h.route(API, code=429, text=None)
            self.assertEqual([], h.run('INTERESTING_FILE', 'https://spiderfoot.net/x'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_bad_farback_option_should_set_errorState(self):
        with self.harness(farback='thirty') as h:
            self.assertEqual([], h.run('INTERESTING_FILE', 'https://spiderfoot.net/x'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
