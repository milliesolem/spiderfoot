# Fixtures (test/unit/modules/fixtures/sfp_sociallinks/), 2026-11-29. No API key was available.
#   error_401.json                   live reply of https://osint.rest/api/... without a key
#   maigret_search_docs_example.json the example in sl-api-docs.readthedocs.io/en/latest/methods-examples.html
#   telegram_user.json, flickr_email.json, linkedin_lookup.json
#                                    placeholder records in the shapes the module parses; Social Links now
#                                    hands out these methods' docs through support only (docs.osint.rest is gone)
import unittest

from modules.sfp_sociallinks import sfp_sociallinks
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json


class TestModuleSociallinks(unittest.TestCase):

    def test_opts(self):
        module = sfp_sociallinks()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_sociallinks()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_sociallinks()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_sociallinks()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_sociallinks()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'EMAILADDR'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def harness(self, **opts):
        return ModuleHarness(sfp_sociallinks, self.default_options, opts=dict(self.default_options, **opts),
                             target_value='jane@example.com', target_type='EMAILADDR')

    def test_no_api_key_makes_no_request(self):
        with self.harness() as h:
            self.assertEqual([], h.run('EMAILADDR', 'jane@example.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)

    def test_email_lookups(self):
        with self.harness(api_key='k') as h:
            h.route(r'^https://osint\.rest/api/flickr/email\?email=jane%40example\.com$', json=fixture_json('sfp_sociallinks/flickr_email.json'))
            h.route(r'^https://osint\.rest/api/linkedin/lookup_by_email/v2\?query=jane%40example\.com$', json=fixture_json('sfp_sociallinks/linkedin_lookup.json'))
            events = h.run('EMAILADDR', 'jane@example.com')

            self.assertEqual(['SOCIAL_MEDIA', 'RAW_RIR_DATA', 'COMPANY_NAME', 'JOB_TITLE', 'SOCIAL_MEDIA', 'RAW_RIR_DATA',
                              'HUMAN_NAME', 'GEOINFO'], [e.eventType for e in events])
            self.assertEqual(['Flickr: <SFURL>https://www.flickr.com/people/00000000@N00/</SFURL>',
                              'LinkedIn: <SFURL>https://www.linkedin.com/in/jane-example-0a1b2c</SFURL>'], h.data('SOCIAL_MEDIA'))
            self.assertEqual(['Example Corp'], h.data('COMPANY_NAME'))
            self.assertEqual(['Security Engineer'], h.data('JOB_TITLE'))
            self.assertEqual(['Jane Example'], h.data('HUMAN_NAME'))
            self.assertEqual(['Springfield, US'], h.data('GEOINFO'))
            # Skype was retired in May 2025; it is no longer queried.
            self.assertEqual(2, len(h.requests))
            self.assertFalse(any('skype' in u for u in h.urls()))
            self.assertEqual('k', h.requests[0]['headers']['Authorization'])

    def test_phone_number_lookup(self):
        with self.harness(api_key='k') as h:
            h.route(r'/api/telegram/user_by_phone\?query=%2B15555550100$', json=fixture_json('sfp_sociallinks/telegram_user.json'))
            h.run('PHONE_NUMBER', '+15555550100')
            self.assertEqual(['Jane Example'], h.data('HUMAN_NAME'))
            self.assertEqual(['jane_example'], h.data('USERNAME'))
            self.assertEqual([], h.data('PHONE_NUMBER'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_username_lookup_with_alias_search(self):
        with self.harness(api_key='k', alias_search=True) as h:
            h.route(r'/api/telegram/user_by_alias\?query=jane_example$', json=fixture_json('sfp_sociallinks/telegram_user.json'))
            h.route(r'/api/maigret_search\?query=jane_example&limit=100&timeout=110$',
                    json=fixture_json('sfp_sociallinks/maigret_search_docs_example.json'))
            h.run('USERNAME', 'jane_example')
            self.assertEqual(['+15555550100'], h.data('PHONE_NUMBER'))
            self.assertEqual(['Jane Example'], h.data('HUMAN_NAME'))
            self.assertEqual(['GitHub (Category: Social Links)\n<SFURL>https://github.com/elonmusk</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_alias_search_is_off_by_default(self):
        with self.harness(api_key='k') as h:
            h.route(r'/api/telegram/', json={'result': {}})
            self.assertEqual([], h.run('USERNAME', 'jane_example'))
            self.assertEqual(1, len(h.requests))

    def test_custom_api_domain(self):
        with self.harness(api_key='k', api_domain='https://sl.example.net/') as h:
            h.run('PHONE_NUMBER', '+15555550100')
            self.assertTrue(h.urls()[0].startswith('https://sl.example.net/api/telegram/user_by_phone?'))

    def test_rejected_key_sets_errorState(self):
        with self.harness(api_key='bad') as h:
            h.route(r'osint\.rest', json=fixture_json('sfp_sociallinks/error_401.json'), code=401)
            self.assertEqual([], h.run('EMAILADDR', 'jane@example.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.run('USERNAME', 'jane_example'))
            self.assertEqual(1, len(h.requests))

    def test_unexpected_shapes_do_not_crash(self):
        with self.harness(api_key='k') as h:
            h.route(r'/flickr/', json={'result': None})
            h.route(r'/linkedin/', text='not json')
            self.assertEqual([], h.run('EMAILADDR', 'jane@example.com'))
            h.route(r'/telegram/', json=[1, 2])
            self.assertEqual([], h.run('PHONE_NUMBER', '+15555550100'))
            self.assertFalse(h.module.errorState)
