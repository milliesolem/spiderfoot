# Fixtures (test/unit/modules/fixtures/sfp_dnsgrep/):
#   documented_example.com.json - the "Response Example" published on
#                                 https://tls.bufferover.run/ (read 2026-11-29), with
#                                 Meta reduced to the Errors list the parser reads.
#                                 No keyed response could be captured.
#   forbidden.json              - GET https://tls.bufferover.run/dns?q=.spiderfoot.net
#                                 without a key on 2026-11-29: HTTP 403 (AWS API
#                                 Gateway ForbiddenException); an invalid key gets the same
import json
import unittest

from modules.sfp_dnsgrep import sfp_dnsgrep
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://tls\.bufferover\.run/dns\?q=\.'


class TestModuleDnsGrep(unittest.TestCase):

    def test_opts(self):
        module = sfp_dnsgrep()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_dnsgrep()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_dnsgrep()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_dnsgrep()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target='example.com', **opts):
        return ModuleHarness(sfp_dnsgrep, self.default_options,
                             opts={'_useragent': 'SpiderFoot', 'api_key': 'k', **opts},
                             target_value=target, target_type='INTERNET_NAME')

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)

    def test_handleEvent_documented_response(self):
        with self.harness() as h:
            h.route(API + r'example\.com$', text=fixture_text('sfp_dnsgrep/documented_example.com.json'))
            h.dns_answer('A', 'www.example.com', ['104.154.120.133'])

            events = h.run('DOMAIN_NAME', 'example.com')

            self.assertEqual([('RAW_RIR_DATA', None), ('INTERNET_NAME_UNRESOLVED', 'blog.example.com'),
                              ('INTERNET_NAME', 'www.example.com')],
                             [(e.eventType, None if e.eventType == 'RAW_RIR_DATA' else e.data) for e in events])
            self.assertEqual(fixture_json('sfp_dnsgrep/documented_example.com.json'),
                             json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertTrue(all(e.sourceEvent.data == 'example.com' for e in events))

            self.assertEqual(['https://tls.bufferover.run/dns?q=.example.com'], h.urls())
            self.assertEqual({'x-api-key': 'k'}, h.requests[0]['headers'])

    def test_hostnames_take_the_last_field_and_filter_non_hosts(self):
        data = {'Meta': {'Errors': []}, 'Results': [
            '203.0.113.5,aa11,"Example, Inc.",*.example.com',
            '203.0.113.5,aa11,"Example, Inc.",Mail.Example.com.',
            '203.0.113.6,bb22,,Plesk',
            '203.0.113.7,cc33,,localhost',
            '203.0.113.8,dd44,Example Inc,mail.example.com',
            '203.0.113.9,ee55,,www.example.org',
            'garbage',
            None,
        ]}
        self.assertEqual(['example.com', 'mail.example.com', 'www.example.org'], sfp_dnsgrep.hostnames(data))

    def test_hostnames_of_the_retired_dnsgrep_format(self):
        data = {'FDNS_A': ['93.184.215.14,example.com', '93.184.215.14,www.example.com'],
                'RDNS': ['93.184.215.15,edge.example.com']}
        self.assertEqual(['example.com', 'www.example.com', 'edge.example.com'], sfp_dnsgrep.hostnames(data))

    def test_handleEvent_reports_only_target_names_once(self):
        body = {'Meta': {'Errors': []}, 'Results': [
            '203.0.113.5,aa11,"Example, Inc.",*.example.com',
            '203.0.113.5,aa11,"Example, Inc.",mail.example.com',
            '203.0.113.6,bb22,,mail.example.com',
            '203.0.113.9,ee55,,www.example.org',
            '203.0.113.9,ee55,,notexample.com',
        ]}
        with self.harness(dns_resolve=False) as h:
            h.route(API, json=body)
            h.run('DOMAIN_NAME', 'example.com')
            self.assertEqual(['mail.example.com'], h.data('INTERNET_NAME'))
            self.assertEqual([], h.data('INTERNET_NAME_UNRESOLVED'))

    def test_handleEvent_forbidden_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_dnsgrep/forbidden.json'), code=403)
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.org'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_quota_exceeded_sets_errorState(self):
        with self.harness() as h:
            h.route(API, json={'message': 'Limit Exceeded'}, code=429)
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_meta_errors_and_no_results(self):
        with self.harness() as h:
            h.route(API, json={'Meta': {'Errors': ['no results']}, 'Results': []})
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_and_failed_responses(self):
        with self.harness() as h:
            h.route(API + r'example\.com$', text='<html>Bad gateway</html>')
            h.route(API + r'example\.org$', text='Internal Server Error', code=500)
            h.route(API + r'example\.net$', json=['not', 'an', 'object'])
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.org'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.net'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.info'))  # unreachable
            self.assertFalse(h.module.errorState)

    def test_handleEvent_skips_duplicate_domains(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_dnsgrep/documented_example.com.json'))
            h.run('DOMAIN_NAME', 'example.com')
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertEqual(1, len(h.requests))
