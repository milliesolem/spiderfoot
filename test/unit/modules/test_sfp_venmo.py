# Fixtures (test/unit/modules/fixtures/sfp_venmo/):
#   user_venmo_business.json   live reply of https://api.venmo.com/v1/users/venmo, 2026-11-29
#   user_not_found.json        live HTTP 400 reply for a username that does not exist, 2026-11-29
#   user_personal_example.json the same record shape as user_venmo_business.json with
#                              placeholder values for a personal account (no real person probed)
import unittest
from unittest import mock

from modules.sfp_venmo import sfp_venmo
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

API = r'^https://api\.venmo\.com/v1/users/'


class TestModuleVenmo(unittest.TestCase):

    def test_opts(self):
        module = sfp_venmo()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_venmo()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_venmo()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_venmo()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        patcher = mock.patch('modules.sfp_venmo.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self):
        return ModuleHarness(sfp_venmo, self.default_options, opts=dict(self.default_options),
                             target_value='jane-example', target_type='USERNAME')

    def test_personal_account_yields_human_name(self):
        with self.harness() as h:
            h.route(API + r'jane-example$', text=fixture_text('sfp_venmo/user_personal_example.json'))
            events = h.run('USERNAME', 'jane-example')

            self.assertEqual(['HUMAN_NAME', 'RAW_RIR_DATA'], [e.eventType for e in events])
            self.assertEqual(['Jane Example'], h.data('HUMAN_NAME'))
            self.assertIn("'username': 'jane-example'", h.data('RAW_RIR_DATA')[0])

    def test_first_and_last_name_used_when_display_name_is_one_word(self):
        with self.harness() as h:
            h.route(API, json={'data': {'username': 'jexample', 'display_name': 'jexample',
                                        'first_name': ' Jane ', 'last_name': 'Example',
                                        'identity_type': 'personal'}})
            h.run('USERNAME', 'jexample')
            self.assertEqual(['Jane Example'], h.data('HUMAN_NAME'))

    def test_business_account_is_not_a_human_name(self):
        # The live record for "venmo" has last_name " ", which used to produce "Venmo  ".
        with self.harness() as h:
            h.route(API + r'venmo$', text=fixture_text('sfp_venmo/user_venmo_business.json'))
            self.assertEqual([], h.run('USERNAME', 'venmo'))
            self.assertEqual(1, len(h.requests))

    def test_unknown_user_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_venmo/user_not_found.json'), code=400)
            self.assertEqual([], h.run('USERNAME', 'nobody-here'))

    def test_missing_names_and_bad_json_do_not_crash(self):
        with self.harness() as h:
            h.route(API + r'a$', json={'data': {'username': 'a', 'display_name': None}})
            h.route(API + r'b$', text='<html>maintenance</html>', code=503)
            self.assertEqual([], h.run('USERNAME', 'a'))
            self.assertEqual([], h.run('USERNAME', 'b'))

    def test_username_is_url_quoted(self):
        with self.harness() as h:
            h.run('USERNAME', 'a/b?c')
            self.assertEqual(['https://api.venmo.com/v1/users/a%2Fb%3Fc'], h.urls())
