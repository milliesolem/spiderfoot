import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://hybrid-analysis.com/api/v2'
# The OpenAPI document the client-rendered docs page (https://hybrid-analysis.com/docs/api/v2) loads.
SPEC = 'https://hybrid-analysis.com/bff/api-docs/v2'


class TestLiveHybridAnalysis(unittest.TestCase):
    """The Hybrid Analysis API v2 endpoints sfp_hybrid_analysis calls still exist."""

    def test_www_host_redirects_to_apex(self):
        # A 301 turns the module's POST into a GET, which is why it calls the apex host directly.
        res = live_fetch('https://www.hybrid-analysis.com/api/v2/search/terms', postData={'domain': 'example.com'},
                         headers={'api-key': 'invalid', 'Accept': 'application/json'})
        self.assertTrue(str(res['realurl']).startswith('https://hybrid-analysis.com/'))

    def test_endpoints_reject_bad_key_with_json_403(self):
        for name, kwargs in (
            ('search/terms', {'postData': {'domain': 'example.com'}}),
            ('report/000000000000000000000000/summary', {}),
        ):
            with self.subTest(endpoint=name):
                res = live_fetch(f'{API}/{name}', headers={'api-key': 'invalid', 'Accept': 'application/json'}, **kwargs)
                self.assertEqual('403', res['code'])
                self.assertIn('message', json.loads(res['content']))

    def test_unknown_route_is_a_json_404(self):
        res = live_fetch(f'{API}/no/such/route', headers={'api-key': 'invalid', 'Accept': 'application/json'})
        self.assertEqual('404', res['code'])

    def test_published_spec_still_documents_the_fields_the_module_reads(self):
        res = live_fetch(SPEC, headers={'Accept': 'application/json'})
        self.assertEqual('200', res['code'])
        spec = json.loads(res['content'])
        self.assertIn(API, [s.get('url') for s in spec['servers']])

        terms = spec['paths']['/search/terms']['post']
        self.assertFalse(terms.get('deprecated'))
        form = terms['requestBody']['content']['application/x-www-form-urlencoded']['schema']['properties']
        self.assertIn('domain', form)
        self.assertIn('host', form)

        summary = spec['paths']['/report/{id}/summary']['get']
        self.assertFalse(summary.get('deprecated'))
        # Free (restricted) keys can call both endpoints.
        self.assertEqual('restricted', terms.get('x-auth-level'))
        self.assertEqual('restricted', summary.get('x-auth-level'))

        schemas = spec['components']['schemas']
        for field in ('result', 'count'):
            self.assertIn(field, schemas['SampleTermsSearch']['properties'])
        for field in ('job_id', 'sha256', 'environment_id'):
            self.assertIn(field, schemas['SampleSearch']['properties'])
        for field in ('domains', 'submissions'):
            self.assertIn(field, schemas['SampleSummary']['properties'])
        self.assertIn('url', schemas['Submission']['properties'])

    def test_search_terms_shape(self):
        key = live_key('HYBRID_ANALYSIS')
        res = live_fetch(f'{API}/search/terms', postData={'domain': 'example.com'},
                         headers={'api-key': key, 'Accept': 'application/json'}, useragent='Falcon Sandbox')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        envelope = data[0] if isinstance(data, list) else data
        self.assertIn('result', envelope)
        if envelope['result']:
            first = envelope['result'][0]
            self.assertIn('sha256', first)
            self.assertTrue(first.get('job_id') or first.get('environment_id') is not None)
            report_id = first.get('job_id') or f"{first['sha256']}:{first['environment_id']}"
            summary = live_fetch(f"{API}/report/{report_id}/summary",
                                 headers={'api-key': key, 'Accept': 'application/json'}, useragent='Falcon Sandbox')
            self.assertEqual('200', summary['code'])
            report = json.loads(summary['content'])
            self.assertIn('domains', report)
            self.assertIn('submissions', report)
