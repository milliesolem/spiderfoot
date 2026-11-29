# Fixtures (test/unit/modules/fixtures/sfp_hunter/), taken 2026-11-29:
#   domain_search_test_api_key.json  real reply of https://api.hunter.io/v2/domain-search?domain=stripe.com with
#                                    Hunter's documented test key "test-api-key" (always the same dummy data)
#   error_authentication_failed.json real HTTP 401 body of the same endpoint with a bad key
#   error_pagination.json            HTTP 400 "pagination_error" of the Domain Search error table in
#                                    https://hunter.io/api-documentation/v2#domain-search (free plans: limit+offset <= 10)
import json
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlparse

from modules.sfp_hunter import sfp_hunter
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text, response

SEARCH = r'^https://api\.hunter\.io/v2/domain-search\?'


def offset_of(url):
    return int(parse_qs(urlparse(url).query)['offset'][0])


class TestModuleHunter(unittest.TestCase):

    def test_opts(self):
        module = sfp_hunter()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_hunter()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_hunter()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_hunter()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_hunter()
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
        patcher = mock.patch('modules.sfp_hunter.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_hunter, self.default_options,
                             opts={**self.default_options, 'api_key': 'test-api-key', **opts},
                             target_value='piedpiper.com', target_type='INTERNET_NAME')

    @staticmethod
    def page(n, total, start=0):
        data = fixture_json('sfp_hunter/domain_search_test_api_key.json')
        template = data['data']['emails'][0]
        data['data']['emails'] = [dict(template, value=f'user{start + i}@piedpiper.com', first_name=f'User{start + i}')
                                  for i in range(n)]
        data['meta']['results'] = total
        return data

    def test_handleEvent_domain_emits_addresses_and_names(self):
        with self.harness() as h:
            h.route(SEARCH + r'domain=piedpiper\.com&offset=0&limit=10$', json=fixture_json('sfp_hunter/domain_search_test_api_key.json'))

            h.run('DOMAIN_NAME', 'piedpiper.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['richard@piedpiper.com'], h.data('EMAILADDR'))
            self.assertEqual(['Possible full name: Richard Hendricks'], h.data('RAW_RIR_DATA'))
            self.assertEqual({'EMAILADDR', 'RAW_RIR_DATA'}, h.types())
            for e in h.emitted():
                self.assertEqual('piedpiper.com', e.sourceEvent.data)
            self.assertEqual('test-api-key', h.requests[0]['headers']['X-API-KEY'])
            self.assertNotIn('test-api-key', h.requests[0]['url'])

    def test_handleEvent_generic_address(self):
        data = fixture_json('sfp_hunter/domain_search_test_api_key.json')
        data['data']['emails'][0].update(value='support@piedpiper.com', first_name=None, last_name=None)
        with self.harness() as h:
            h.route(SEARCH, json=data)

            h.run('INTERNET_NAME', 'piedpiper.com')

            self.assertEqual(['support@piedpiper.com'], h.data('EMAILADDR_GENERIC'))
            self.assertEqual([], h.data('RAW_RIR_DATA'))

    def test_handleEvent_paginates_until_all_results_are_fetched(self):
        with self.harness() as h:
            h.route(SEARCH, lambda url, kw: response(json_body=self.page(10 if offset_of(url) < 20 else 5, 25, offset_of(url))))

            h.run('DOMAIN_NAME', 'piedpiper.com')

            self.assertEqual([0, 10, 20], [offset_of(u) for u in h.urls()])
            self.assertEqual(25, len(h.data('EMAILADDR')))
            self.assertEqual('user24@piedpiper.com', h.data('EMAILADDR')[-1])

    def test_handleEvent_short_page_stops_pagination(self):
        # meta.results over-promises; an empty page used to loop forever.
        with self.harness() as h:
            h.route(SEARCH, lambda url, kw: response(json_body=self.page(10 if offset_of(url) == 0 else 0, 40, offset_of(url))))

            h.run('DOMAIN_NAME', 'piedpiper.com')

            self.assertEqual([0, 10], [offset_of(u) for u in h.urls()])
            self.assertEqual(10, len(h.data('EMAILADDR')))

    def test_handleEvent_free_plan_pagination_error_is_not_fatal(self):
        with self.harness() as h:
            h.route(SEARCH + r'.*offset=0&', json=self.page(10, 40))
            h.route(SEARCH + r'.*offset=10&', text=fixture_text('sfp_hunter/error_pagination.json'), code=400)

            h.run('DOMAIN_NAME', 'piedpiper.com')

            self.assertEqual(10, len(h.data('EMAILADDR')))
            self.assertFalse(h.module.errorState)
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_no_results_or_bad_reply_emits_nothing(self):
        empty = fixture_json('sfp_hunter/domain_search_test_api_key.json')
        empty['data']['emails'] = []
        empty['meta']['results'] = 0
        for code, body in [(200, json.dumps(empty)), (200, '{"data": '), (200, '{"errors": []}'), (404, ''), (500, '')]:
            with self.subTest(code=code, body=body):
                with self.harness() as h:
                    h.route(SEARCH, text=body, code=code)

                    h.run('DOMAIN_NAME', 'piedpiper.com')

                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)
                    self.assertEqual(1, len(h.requests))

    def test_handleEvent_invalid_key_or_usage_limit_sets_errorState(self):
        for code, body in [(401, fixture_text('sfp_hunter/error_authentication_failed.json')),
                           (429, '{"errors":[{"id":"too_many_requests","code":429,"details":"You have reached your monthly quota"}]}')]:
            with self.subTest(code=code):
                with self.harness() as h:
                    h.route(SEARCH, text=body, code=code)

                    h.run('DOMAIN_NAME', 'piedpiper.com')
                    h.run('DOMAIN_NAME', 'hooli.com')

                    self.assertTrue(h.module.errorState)
                    self.assertEqual([], h.emitted())
                    self.assertEqual(1, len(h.requests))

    def test_handleEvent_rate_limit_is_retried(self):
        with self.harness() as h:
            h.route(SEARCH, text='{"errors":[{"id":"too_many_requests","code":403}]}', code=403, times=1)
            h.route(SEARCH, json=fixture_json('sfp_hunter/domain_search_test_api_key.json'))

            h.run('DOMAIN_NAME', 'piedpiper.com')

            self.assertEqual(2, len(h.requests))
            self.assertEqual(['richard@piedpiper.com'], h.data('EMAILADDR'))

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            h.run('DOMAIN_NAME', 'piedpiper.com')

            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
