# Fixtures (test/unit/modules/fixtures/sfp_dehashed/), taken 2026-11-29:
#   search_v2_example.json          example response of POST /v2/search in https://app.dehashed.com/documentation/api
#   error_issue_with_api_key.json   real HTTP 403 body of api.dehashed.com/v2/search with a bad Dehashed-Api-Key
#   error_insufficient_credits.json HTTP 403 example from the same documentation's error table
#   error_too_many_requests.json    HTTP 429 example from the same documentation
#   v1_search_404.json              real HTTP 404 body now served by the retired v1 endpoint /search
import json
import unittest
from unittest import mock

from modules.sfp_dehashed import sfp_dehashed
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text, response

SEARCH = r'^https://api\.dehashed\.com/v2/search$'


class TestModuleDehashed(unittest.TestCase):

    def test_opts(self):
        module = sfp_dehashed()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_dehashed()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_dehashed()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_dehashed()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_dehashed()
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

    def setUp(self):
        patcher = mock.patch('modules.sfp_dehashed.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, target='example.com', target_type='INTERNET_NAME', **opts):
        return ModuleHarness(sfp_dehashed, self.default_options,
                             opts={**self.default_options, 'api_key': 'dk', **opts},
                             target_value=target, target_type=target_type)

    def test_handleEvent_email_emits_compromised_credentials(self):
        with self.harness(target='test@example.com', target_type='EMAILADDR') as h:
            h.route(SEARCH, json=fixture_json('sfp_dehashed/search_v2_example.json'), method='POST')

            h.run('EMAILADDR', 'test@example.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['test@example.com [Example Database Name]'], h.data('EMAILADDR_COMPROMISED'))
            self.assertEqual(['test@example.com:examplepassword [Example Database Name]'], h.data('PASSWORD_COMPROMISED'))
            self.assertEqual(['test@example.com:password:salt||passwordhash [Example Database Name]'], h.data('HASH_COMPROMISED'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))
            self.assertIn("'database_name': 'Example Database Name'", h.data('RAW_RIR_DATA')[0])
            self.assertEqual([], h.data('EMAILADDR'))
            for e in h.emitted():
                self.assertEqual('test@example.com', e.sourceEvent.data)

            req = h.requests[0]
            self.assertEqual('dk', req['headers']['Dehashed-Api-Key'])
            self.assertEqual('application/json', req['headers']['Content-Type'])
            self.assertEqual({'query': 'email:test@example.com', 'page': 1, 'size': 10000,
                              'wildcard': False, 'regex': False, 'de_dupe': True}, json.loads(req['postData']))

    def test_handleEvent_domain_emits_addresses_with_credentials_as_children(self):
        with self.harness() as h:
            h.route(SEARCH, json=fixture_json('sfp_dehashed/search_v2_example.json'), method='POST')

            h.run('DOMAIN_NAME', 'example.com')

            self.assertEqual(['test@example.com'], h.data('EMAILADDR'))
            self.assertEqual(['test@example.com [Example Database Name]'], h.data('EMAILADDR_COMPROMISED'))
            self.assertEqual(['test@example.com:examplepassword [Example Database Name]'], h.data('PASSWORD_COMPROMISED'))
            self.assertEqual('example.com', h.emitted('EMAILADDR')[0].sourceEvent.data)
            for t in ['EMAILADDR_COMPROMISED', 'PASSWORD_COMPROMISED', 'HASH_COMPROMISED', 'RAW_RIR_DATA']:
                self.assertEqual('test@example.com', h.emitted(t)[0].sourceEvent.data)
            self.assertEqual('email_domain:example.com', json.loads(h.requests[0]['postData'])['query'])

    def test_handleEvent_domain_ignores_addresses_on_other_domains(self):
        data = fixture_json('sfp_dehashed/search_v2_example.json')
        data['entries'][0]['email'] = ['someone@example.org', 'Test@Example.com']
        with self.harness() as h:
            h.route(SEARCH, json=data, method='POST')

            h.run('DOMAIN_NAME', 'example.com')

            self.assertEqual(['Test@Example.com'], h.data('EMAILADDR'))
            self.assertEqual(['Test@Example.com [Example Database Name]'], h.data('EMAILADDR_COMPROMISED'))

    def test_handleEvent_domain_address_case_variants_are_one_address(self):
        data = fixture_json('sfp_dehashed/search_v2_example.json')
        upper = json.loads(json.dumps(data['entries'][0]))
        upper['email'] = ['TEST@example.com']
        data['entries'].append(upper)
        with self.harness() as h:
            h.route(SEARCH, json=data, method='POST')

            h.run('DOMAIN_NAME', 'example.com')

            self.assertEqual(['test@example.com'], h.data('EMAILADDR'))
            self.assertEqual(['test@example.com [Example Database Name]'], h.data('EMAILADDR_COMPROMISED'))
            self.assertEqual(1, len(h.data('PASSWORD_COMPROMISED')))

    def test_handleEvent_paginates_until_total_is_reached(self):
        page = fixture_json('sfp_dehashed/search_v2_example.json')
        page['total'] = 3
        with self.harness(per_page=1, max_pages=5) as h:
            def answer(url, kwargs):
                n = json.loads(kwargs['postData'])['page']
                body = json.loads(json.dumps(page))
                body['entries'][0]['database_name'] = f'DB{n}'
                return response(json_body=body)
            h.route(SEARCH, answer, method='POST')

            h.run('EMAILADDR', 'test@example.com')

            self.assertEqual([1, 2, 3], [json.loads(r['postData'])['page'] for r in h.requests])
            self.assertEqual(['test@example.com [DB1]', 'test@example.com [DB2]', 'test@example.com [DB3]'],
                             h.data('EMAILADDR_COMPROMISED'))

    def test_handleEvent_page_size_is_capped_by_the_50000_result_limit(self):
        page = fixture_json('sfp_dehashed/search_v2_example.json')
        page['total'] = 1000000
        page['entries'] = page['entries'] * 10000
        with self.harness(per_page=50000, max_pages=10) as h:
            h.route(SEARCH, json=page, method='POST')

            h.run('EMAILADDR', 'test@example.com')

            bodies = [json.loads(r['postData']) for r in h.requests]
            self.assertEqual([1, 2, 3, 4, 5], [b['page'] for b in bodies])
            self.assertEqual({10000}, {b['size'] for b in bodies})

    def test_handleEvent_no_entries_emits_nothing(self):
        for body in ['{"balance": 99, "entries": [], "took": "2ms", "total": 0}', '{"entries": ', '[]', '']:
            with self.subTest(body=body):
                with self.harness() as h:
                    h.route(SEARCH, text=body, method='POST')

                    h.run('DOMAIN_NAME', 'example.com')

                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)

    def test_handleEvent_auth_and_credit_errors_set_errorState(self):
        auth_400 = '{"error": "issue with authentication"}'
        for code, body in [(403, fixture_text('sfp_dehashed/error_issue_with_api_key.json')),
                           (403, fixture_text('sfp_dehashed/error_insufficient_credits.json')),
                           (401, '{"error": "No Authorization header present"}'),
                           (400, auth_400), (400, '')]:
            with self.subTest(code=code, body=body):
                with self.harness() as h:
                    h.route(SEARCH, text=body, code=code, method='POST')

                    h.run('DOMAIN_NAME', 'example.com')
                    h.run('DOMAIN_NAME', 'example.net')

                    self.assertTrue(h.module.errorState)
                    self.assertEqual([], h.emitted())
                    self.assertEqual(1, len(h.requests))

    def test_handleEvent_every_password_of_a_repeated_address_is_reported(self):
        data = fixture_json('sfp_dehashed/search_v2_example.json')
        second = json.loads(json.dumps(data['entries'][0]))
        second.update(id='5603802199', password=['otherpassword'], hashed_password=[])
        duplicate = json.loads(json.dumps(data['entries'][0]))
        data['entries'] += [second, duplicate]
        with self.harness() as h:
            h.route(SEARCH, json=data, method='POST')

            h.run('DOMAIN_NAME', 'example.com')

            self.assertEqual(['test@example.com'], h.data('EMAILADDR'))
            self.assertEqual(['test@example.com [Example Database Name]'], h.data('EMAILADDR_COMPROMISED'))
            self.assertEqual(['test@example.com:examplepassword [Example Database Name]',
                              'test@example.com:otherpassword [Example Database Name]'], h.data('PASSWORD_COMPROMISED'))
            self.assertEqual(['test@example.com:password:salt||passwordhash [Example Database Name]'], h.data('HASH_COMPROMISED'))
            # The exact duplicate row adds nothing new and is not re-reported.
            self.assertEqual(2, len(h.data('RAW_RIR_DATA')))

    def test_handleEvent_pagination_fault_is_not_fatal(self):
        page = fixture_json('sfp_dehashed/search_v2_example.json')
        page['total'] = 50
        with self.harness(per_page=1, max_pages=5) as h:
            h.route(SEARCH, json=page, method='POST', times=1)
            h.route(SEARCH, text='{"error": "deep pagination error: pages must be fetched sequentially - please restart from page 1"}',
                    code=400, method='POST')

            h.run('EMAILADDR', 'test@example.com')
            h.run('EMAILADDR', 'other@example.com')

            self.assertFalse(h.module.errorState)
            self.assertEqual(['test@example.com [Example Database Name]'], h.data('EMAILADDR_COMPROMISED'))
            self.assertEqual([1, 2, 1], [json.loads(r['postData'])['page'] for r in h.requests])

    def test_handleEvent_rate_limit_is_retried_once(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_dehashed/error_too_many_requests.json'), code=429, method='POST', times=1)
            h.route(SEARCH, json=fixture_json('sfp_dehashed/search_v2_example.json'), method='POST')

            h.run('EMAILADDR', 'test@example.com')

            self.assertEqual(2, len(h.requests))
            self.assertEqual(['test@example.com [Example Database Name]'], h.data('EMAILADDR_COMPROMISED'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            h.run('EMAILADDR', 'test@example.com')

            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)

    def test_handleEvent_ignores_own_events(self):
        with self.harness() as h:
            h.route(SEARCH, json=fixture_json('sfp_dehashed/search_v2_example.json'), method='POST')
            # The scanner names each module instance; the harness leaves the default.
            h.module.__name__ = 'sfp_dehashed'

            h.module.handleEvent(SpiderFootEvent('EMAILADDR', 'test@example.com', 'sfp_dehashed', h.root))

            self.assertEqual([], h.requests)
