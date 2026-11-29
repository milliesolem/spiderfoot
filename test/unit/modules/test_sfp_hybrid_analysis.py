# Fixtures (test/unit/modules/fixtures/sfp_hybrid_analysis/), prepared 2026-11-29 without a key:
#   search_terms_domain.json                   POST /api/v2/search/terms reply (SampleTermsSearch: search_terms,
#                                              count, result[] of SampleSearch with job_id, sha256, environment_id);
#                                              values are illustrative
#   report_summary_6a1f0c2e8b3d4a5e6f708192.json  GET /api/v2/report/{id}/summary reply (SampleSummary: domains,
#                                              hosts, submissions[] of Submission with url)
# Both shapes were checked against the OpenAPI document the docs page (https://hybrid-analysis.com/docs/api/v2)
# renders, served at https://hybrid-analysis.com/bff/api-docs/v2 (v2.38.0). Both endpoints are x-auth-level
# "restricted", so free keys can use them.
#   error_key_incompatible.json                real HTTP 403 body from hybrid-analysis.com/api/v2/search/terms
#                                              with a bad key
import unittest
from unittest import mock

from modules.sfp_hybrid_analysis import sfp_hybrid_analysis
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

TERMS = r'^https://hybrid-analysis\.com/api/v2/search/terms$'
SUMMARY = r'^https://hybrid-analysis\.com/api/v2/report/6a1f0c2e8b3d4a5e6f708192/summary$'
OTHER_SUMMARY = r'/report/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855:310/summary$'


class TestModuleHybridAnalysis(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch('modules.sfp_hybrid_analysis.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_hybrid_analysis, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_opts(self):
        module = sfp_hybrid_analysis()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_hybrid_analysis()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_hybrid_analysis()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_hybrid_analysis()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "400", "404", "410", "425"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_hybrid_analysis()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["401", "402", "403", "429", "500", "502", "503"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_hybrid_analysis()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_hybrid_analysis()
        module.setup(sf, dict())
        module.setTarget(SpiderFootTarget('example target value', 'IP_ADDRESS'))
        evt = SpiderFootEvent('ROOT', 'example data', '', '')
        self.assertIsNone(module.handleEvent(evt))
        self.assertTrue(module.errorState)

    def test_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_domain_search_and_report_summaries(self):
        with self.harness() as h:
            h.route(TERMS, json=fixture_json('sfp_hybrid_analysis/search_terms_domain.json'), method='POST')
            h.route(SUMMARY, json=fixture_json('sfp_hybrid_analysis/report_summary_6a1f0c2e8b3d4a5e6f708192.json'), method='GET')
            h.route(OTHER_SUMMARY, json={'message': 'Report not found'}, code=404)
            h.dns_answer('A', 'cdn.spiderfoot.net', ['203.0.113.5'])
            h.dns_answer('A', 'dl.spiderfoot.net', ['203.0.113.6'])
            events = h.run('DOMAIN_NAME', 'spiderfoot.net')

            self.assertEqual({'domain': 'spiderfoot.net'}, h.requests[0]['postData'])
            self.assertEqual('k', h.requests[0]['headers']['api-key'])
            # One report per sample: the second job of the same sha256 is not fetched;
            # the sample without a job ID is fetched as sha256:environment_id.
            self.assertEqual([
                'https://hybrid-analysis.com/api/v2/search/terms',
                'https://hybrid-analysis.com/api/v2/report/6a1f0c2e8b3d4a5e6f708192/summary',
                'https://hybrid-analysis.com/api/v2/report/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855:310/summary',
            ], h.urls())
            self.assertEqual(['RAW_RIR_DATA', 'RAW_RIR_DATA', 'LINKED_URL_INTERNAL', 'INTERNET_NAME', 'INTERNET_NAME'],
                             [e.eventType for e in events])
            self.assertEqual(['https://dl.spiderfoot.net/files/invoice.exe'], h.data('LINKED_URL_INTERNAL'))
            # spiderfoot.net itself was the query; evil.example.org is not on the target.
            self.assertEqual(['cdn.spiderfoot.net', 'dl.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertFalse(h.module.errorState)

    def test_unresolvable_hosts_are_reported_as_unresolved(self):
        with self.harness() as h:
            h.route(TERMS, json=fixture_json('sfp_hybrid_analysis/search_terms_domain.json'))
            h.route(SUMMARY, json=fixture_json('sfp_hybrid_analysis/report_summary_6a1f0c2e8b3d4a5e6f708192.json'))
            h.route(OTHER_SUMMARY, json={'message': 'Report not found'}, code=404)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(['cdn.spiderfoot.net', 'dl.spiderfoot.net'], h.data('INTERNET_NAME_UNRESOLVED'))
            self.assertEqual([], h.data('INTERNET_NAME'))

    def test_ip_address_searches_by_host(self):
        with self.harness(verify=False) as h:
            h.route(TERMS, json=fixture_json('sfp_hybrid_analysis/search_terms_domain.json'))
            h.route(SUMMARY, json=fixture_json('sfp_hybrid_analysis/report_summary_6a1f0c2e8b3d4a5e6f708192.json'))
            h.route(OTHER_SUMMARY, json={'message': 'Report not found'}, code=404)
            h.run('IP_ADDRESS', '203.0.113.10')
            self.assertEqual({'host': '203.0.113.10'}, h.requests[0]['postData'])
            self.assertEqual(['cdn.spiderfoot.net', 'dl.spiderfoot.net', 'spiderfoot.net'], h.data('INTERNET_NAME'))

    def test_max_reports_limits_summary_requests(self):
        with self.harness(max_reports=1) as h:
            h.route(TERMS, json=fixture_json('sfp_hybrid_analysis/search_terms_domain.json'))
            h.route(SUMMARY, json=fixture_json('sfp_hybrid_analysis/report_summary_6a1f0c2e8b3d4a5e6f708192.json'))
            h.route(OTHER_SUMMARY, json={'message': 'Report not found'}, code=404)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(2, len(h.requests))

    def test_container_report_410_is_not_fatal(self):
        # /report/{id}/summary answers 410 SampleGone for container files.
        with self.harness() as h:
            h.route(TERMS, json=fixture_json('sfp_hybrid_analysis/search_terms_domain.json'))
            h.route(SUMMARY, json={'message': 'Container files have no summary', 'related_id': ['x']}, code=410)
            h.route(OTHER_SUMMARY, json=fixture_json('sfp_hybrid_analysis/report_summary_6a1f0c2e8b3d4a5e6f708192.json'))
            h.dns_answer('A', 'cdn.spiderfoot.net', ['203.0.113.5'])
            h.dns_answer('A', 'dl.spiderfoot.net', ['203.0.113.6'])
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertFalse(h.module.errorState)
            self.assertEqual(3, len(h.requests))
            self.assertEqual(['cdn.spiderfoot.net', 'dl.spiderfoot.net'], h.data('INTERNET_NAME'))

    def test_search_reply_as_array_of_envelopes(self):
        # The published OpenAPI declares the 200 reply as an array of SampleTermsSearch.
        with self.harness(max_reports=1) as h:
            h.route(TERMS, json=[fixture_json('sfp_hybrid_analysis/search_terms_domain.json')])
            h.route(SUMMARY, json=fixture_json('sfp_hybrid_analysis/report_summary_6a1f0c2e8b3d4a5e6f708192.json'))
            h.dns_answer('A', 'cdn.spiderfoot.net', ['203.0.113.5'])
            h.dns_answer('A', 'dl.spiderfoot.net', ['203.0.113.6'])
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(['https://dl.spiderfoot.net/files/invoice.exe'], h.data('LINKED_URL_INTERNAL'))
            self.assertEqual(['cdn.spiderfoot.net', 'dl.spiderfoot.net'], h.data('INTERNET_NAME'))

    def test_no_results_emits_nothing(self):
        with self.harness() as h:
            h.route(TERMS, json={'search_terms': [{'id': 'domain', 'value': 'spiderfoot.net'}], 'count': 0, 'result': []})
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertEqual(1, len(h.requests))

    def test_incompatible_key_sets_errorState(self):
        with self.harness() as h:
            h.route(TERMS, text=fixture_text('sfp_hybrid_analysis/error_key_incompatible.json'), code=403)
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertEqual(1, len(h.requests))

    def test_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(TERMS, text='<html>maintenance</html>')
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertFalse(h.module.errorState)
