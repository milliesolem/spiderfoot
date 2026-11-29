# Fixtures:
#   fixtures/sfp_gravatar/profile_public.json: the key set of a real unauthenticated
#       GET https://api.gravatar.com/v3/profiles/<sha256> response captured 2026-11-29, filled with the
#       example values of the official OpenAPI spec (https://api.gravatar.com/v3/openapi) rather than a real person.
#   fixtures/sfp_gravatar/profile_authenticated.json: the same profile with the fields the OpenAPI spec says only
#       authenticated requests receive (first_name, last_name, contact_info, payments, links...), using the spec's
#       example values; wallet addresses are well-known format examples. Written 2026-11-29.
#   fixtures/sfp_gravatar/not_found.json: real 404 body for an unknown hash, captured 2026-11-29.
import json
import unittest
from unittest import mock

from modules.sfp_gravatar import sfp_gravatar
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

EMAIL = 'alex.morgan@example.com'
EMAIL_SHA256 = '22513a1ac472424f9b26cfa77cd5d10392f3329fe7a1a07fbd955710464b734f'
PROFILE = r'api\.gravatar\.com/v3/profiles/'


class TestModuleGravatar(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch('modules.sfp_gravatar.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_opts(self):
        module = sfp_gravatar()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_gravatar()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_gravatar()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_gravatar()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_gravatar, self.default_options, opts={**self.default_options, **opts},
                             target_value='example.com', target_type='INTERNET_NAME')

    def test_handleEvent_public_profile(self):
        fixture = fixture_json('sfp_gravatar/profile_public.json')
        with self.harness() as h:
            h.route(PROFILE, json=fixture)
            h.run('EMAILADDR', ' Alex.Morgan@Example.com')

            # The address is trimmed and lower-cased before it is hashed with SHA256
            self.assertEqual([f'https://api.gravatar.com/v3/profiles/{EMAIL_SHA256}'], h.urls())
            self.assertNotIn('Authorization', h.requests[0]['headers'])

            self.assertEqual(['example'], h.data('USERNAME'))
            self.assertEqual(fixture, json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertEqual(['Possible full name: Alex Morgan'], h.data('RAW_RIR_DATA')[1:])
            # The hidden X account is not reported
            self.assertEqual([
                'Tumblr: <SFURL>https://example.tumblr.com/</SFURL>',
                'Github: <SFURL>https://github.com/example</SFURL>',
            ], h.data('SOCIAL_MEDIA'))
            self.assertEqual({'RAW_RIR_DATA', 'USERNAME', 'SOCIAL_MEDIA'}, h.types())

    def test_handleEvent_authenticated_profile(self):
        with self.harness(api_key='gravatar-key') as h:
            h.route(PROFILE, json=fixture_json('sfp_gravatar/profile_authenticated.json'))
            h.run('EMAILADDR', EMAIL)

            self.assertEqual('Bearer gravatar-key', h.requests[0]['headers']['Authorization'])
            self.assertEqual(['example'], h.data('USERNAME'))
            self.assertEqual(['Possible full name: Alex Morgan'], h.data('RAW_RIR_DATA')[1:])
            self.assertEqual(['+1-555-555-0102', '+1-555-555-0101', '+1-555-555-0100'], h.data('PHONE_NUMBER'))
            self.assertEqual(['alex@example.com'], h.data('EMAILADDR'))
            self.assertEqual(['Tumblr: <SFURL>https://example.tumblr.com/</SFURL>'], h.data('SOCIAL_MEDIA'))
            self.assertEqual(['0x52908400098527886E0F7030069857D2E4169EE7'], h.data('ETHEREUM_ADDRESS'))
            self.assertEqual(['bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq'], h.data('BITCOIN_ADDRESS'))

    def test_handleEvent_organisation_name_is_not_reported_as_full_name(self):
        profile = fixture_json('sfp_gravatar/profile_authenticated.json')
        profile.update({'is_organization': True, 'display_name': 'ACME Corp', 'first_name': '', 'last_name': ''})
        with self.harness(api_key='gravatar-key') as h:
            h.route(PROFILE, json=profile)
            h.run('EMAILADDR', EMAIL)
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))
            self.assertFalse([d for d in h.data('RAW_RIR_DATA') if d.startswith('Possible full name')])
            self.assertEqual(['example'], h.data('USERNAME'))

    def test_handleEvent_contact_email_same_as_input_is_not_reported(self):
        with self.harness(api_key='gravatar-key') as h:
            h.route(PROFILE, json=fixture_json('sfp_gravatar/profile_authenticated.json'))
            h.run('EMAILADDR', 'ALEX@example.com')
            self.assertEqual([], h.data('EMAILADDR'))

    def test_handleEvent_profile_not_found_emits_nothing(self):
        with self.harness() as h:
            h.route(PROFILE, json=fixture_json('sfp_gravatar/not_found.json'), code=404)
            self.assertEqual([], h.run('EMAILADDR', EMAIL))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rate_limited_emits_nothing(self):
        with self.harness() as h:
            h.route(PROFILE, json={'error': 'Rate limit exceeded'}, code=429)
            self.assertEqual([], h.run('EMAILADDR', EMAIL))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rejected_key_sets_errorState(self):
        with self.harness(api_key='bad') as h:
            h.route(PROFILE, json={'error': 'You are not authorized to perform this action'}, code=401)
            self.assertEqual([], h.run('EMAILADDR', EMAIL))
            self.assertTrue(h.module.errorState)
            h.run('EMAILADDR', 'other@example.com')
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(PROFILE, text='{"hash": "31c5')
            self.assertEqual([], h.run('EMAILADDR', EMAIL))

    def test_handleEvent_same_address_is_queried_once(self):
        with self.harness() as h:
            h.route(PROFILE, json=fixture_json('sfp_gravatar/not_found.json'), code=404)
            h.run('EMAILADDR', EMAIL)
            h.run('EMAILADDR', EMAIL)
            self.assertEqual(1, len(h.requests))
