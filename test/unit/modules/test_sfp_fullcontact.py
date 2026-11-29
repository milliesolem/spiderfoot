# Fixtures (test/unit/modules/fixtures/sfp_fullcontact/), taken 2026-11-29:
#   company_enrich_fullcontact.com.json  example response of POST /v3/company.enrich in
#                                        https://docs.fullcontact.com/docs/company-enrich-overview (images, traffic
#                                        and industry blocks trimmed; the example's unbalanced brace fixed)
#   person_enrich_example.json           example response of POST /v3/person.enrich in
#                                        https://docs.fullcontact.com/docs/getting-started-with-enrich-1
#   error_invalid_access_token.json      real HTTP 401 body of api.fullcontact.com/v3/person.enrich with a bad key
#   error_profile_not_found.json         HTTP 404 body in the same {"status","message"} shape as the real 401
import json
import unittest
from unittest import mock

from modules.sfp_fullcontact import sfp_fullcontact
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

COMPANY = r'^https://api\.fullcontact\.com/v3/company\.enrich$'
PERSON = r'^https://api\.fullcontact\.com/v3/person\.enrich$'


class TestModuleFullcontact(unittest.TestCase):

    def test_opts(self):
        module = sfp_fullcontact()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_fullcontact()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_fullcontact()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_fullcontact()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_fullcontact()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'IP_ADDRESS'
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

    def setUp(self):
        patcher = mock.patch('modules.sfp_fullcontact.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_fullcontact, self.default_options,
                             opts={**self.default_options, 'api_key': 'fk', 'max_age_days': '0', **opts},
                             target_value='fullcontact.com', target_type='INTERNET_NAME')

    def test_handleEvent_domain_emits_company_contacts(self):
        with self.harness() as h:
            h.route(COMPANY, json=fixture_json('sfp_fullcontact/company_enrich_fullcontact.com.json'), method='POST')

            h.run('DOMAIN_NAME', 'fullcontact.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['team@fullcontact.com'], h.data('EMAILADDR'))
            self.assertEqual(['support@fullcontact.com', 'sales@fullcontact.com'], h.data('EMAILADDR_GENERIC'))
            self.assertEqual(['+1 (720) 475-1292', '+1 (888) 330-6943', '(303) 717-0414'], h.data('PHONE_NUMBER'))
            self.assertEqual(['Denver, United States'], h.data('GEOINFO'))
            self.assertEqual(['1755 Blake Street Suite 450 Denver CO 80202'], h.data('PHYSICAL_ADDRESS'))
            self.assertEqual([], h.data('RAW_RIR_DATA'))
            for e in h.emitted():
                self.assertEqual('fullcontact.com', e.sourceEvent.data)

            req = h.requests[0]
            self.assertEqual({'domain': 'fullcontact.com'}, json.loads(req['postData']))
            self.assertEqual('Bearer fk', req['headers']['Authorization'])
            self.assertEqual('application/json', req['headers']['Content-Type'])

    def test_handleEvent_email_emits_full_name(self):
        with self.harness() as h:
            h.route(PERSON, json=fixture_json('sfp_fullcontact/person_enrich_example.json'), method='POST')

            h.run('EMAILADDR', 'snriedel85@gmail.com')

            self.assertEqual(['Possible full name: Shawn D Riedel'], h.data('RAW_RIR_DATA'))
            self.assertEqual({'email': 'snriedel85@gmail.com'}, json.loads(h.requests[0]['postData']))

    def test_handleEvent_records_older_than_max_age_are_dropped(self):
        with self.harness(max_age_days='365') as h:
            h.route(COMPANY, json=fixture_json('sfp_fullcontact/company_enrich_fullcontact.com.json'), method='POST')

            h.run('DOMAIN_NAME', 'fullcontact.com')

            self.assertEqual([], h.emitted())

    def test_handleEvent_unparsable_update_date_is_kept(self):
        data = fixture_json('sfp_fullcontact/company_enrich_fullcontact.com.json')
        data['updated'] = 'recently'
        with self.harness(max_age_days='365') as h:
            h.route(COMPANY, json=data, method='POST')

            h.run('DOMAIN_NAME', 'fullcontact.com')

            self.assertEqual(['team@fullcontact.com'], h.data('EMAILADDR'))

    def test_handleEvent_no_match_or_bad_reply_emits_nothing(self):
        for code, body in [(404, fixture_text('sfp_fullcontact/error_profile_not_found.json')),
                           (202, '{"status":202,"message":"Queued for search."}'),
                           (422, '{"status":422,"message":"Invalid email address"}'),
                           (200, '{"name": '),
                           (200, '')]:
            with self.subTest(code=code, body=body):
                with self.harness() as h:
                    h.route(PERSON, text=body, code=code, method='POST')

                    h.run('EMAILADDR', 'nobody@fullcontact.com')

                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)

    def test_handleEvent_rejected_key_sets_errorState(self):
        for code in [401, 403]:
            with self.subTest(code=code):
                with self.harness() as h:
                    h.route(r'^https://api\.fullcontact\.com/', text=fixture_text('sfp_fullcontact/error_invalid_access_token.json'),
                            code=code, method='POST')

                    h.run('EMAILADDR', 'bart@fullcontact.com')
                    h.run('DOMAIN_NAME', 'fullcontact.com')

                    self.assertTrue(h.module.errorState)
                    self.assertEqual(1, len(h.requests))

    def test_handleEvent_throttling_is_retried(self):
        with self.harness() as h:
            h.route(COMPANY, text='{"status":429,"message":"Rate limit exceeded"}', code=429, method='POST', times=2)
            h.route(COMPANY, json=fixture_json('sfp_fullcontact/company_enrich_fullcontact.com.json'), method='POST')

            h.run('DOMAIN_NAME', 'fullcontact.com')

            self.assertEqual(3, len(h.requests))
            self.assertEqual(['team@fullcontact.com'], h.data('EMAILADDR'))

    def test_handleEvent_unexpected_nested_shapes_are_skipped(self):
        data = fixture_json('sfp_fullcontact/company_enrich_fullcontact.com.json')
        data['details']['emails'] = ['team@fullcontact.com', {'label': 'work'}, {'value': 'team@fullcontact.com'}]
        data['details']['phones'] = {'value': '+1 (720) 475-1292'}
        data['details']['locations'] = ['Denver', None]
        with self.harness() as h:
            h.route(COMPANY, json=data, method='POST')

            h.run('DOMAIN_NAME', 'fullcontact.com')

            self.assertEqual(['team@fullcontact.com'], h.data('EMAILADDR'))
            self.assertEqual({'EMAILADDR'}, h.types())

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            h.run('DOMAIN_NAME', 'fullcontact.com')

            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
