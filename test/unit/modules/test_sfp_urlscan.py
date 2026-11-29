# Fixtures:
#   sfp_urlscan/search_domain.json - real responses from
#   https://urlscan.io/api/v1/search/?q=domain:spiderfoot.net (first result) and
#   ...?q=domain:example.com (the www.rappler.com result, kept as an off-target
#   page), captured 2026-11-29 and trimmed to the fields the module reads.
import json

import unittest

from modules.sfp_urlscan import sfp_urlscan
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', '// ===END ICANN DOMAINS===']


class TestModuleUrlscan(unittest.TestCase):

    def test_opts(self):
        module = sfp_urlscan()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_urlscan()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_urlscan()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_urlscan()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_urlscan, self.default_options, opts={**self.default_options, '_internettlds': TLDS, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_search_results_should_emit_target_hosts_only(self):
        with self.harness() as h:
            h.route(r'urlscan\.io/api/v1/search/\?q=domain%3Aspiderfoot\.net$', json=fixture_json('sfp_urlscan/search_domain.json'))
            h.dns_answer('A', 'sf-481e9e1.hx.spiderfoot.net', ['134.209.128.174'])
            h.run('INTERNET_NAME', 'spiderfoot.net')

            self.assertEqual(['https://sf-481e9e1.hx.spiderfoot.net/'], h.data('LINKED_URL_INTERNAL'))
            self.assertEqual(['sf-481e9e1.hx.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual(['US'], h.data('GEOINFO'))
            self.assertEqual(['14061'], h.data('BGP_AS_MEMBER'))
            self.assertEqual(['nginx/1.31.1'], h.data('WEBSERVER_BANNER'))
            self.assertEqual([], h.data('DOMAIN_NAME'))
            self.assertEqual([], h.data('INTERNET_NAME_UNRESOLVED'))
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual(2, len(raw))
            # The off-target page (www.rappler.com) must not leak into any event.
            self.assertFalse(any('rappler' in e.data for e in h.emitted() if e.eventType != 'RAW_RIR_DATA'))
            self.assertEqual([], h.unmatched)

    def test_handleEvent_unresolvable_host_should_be_reported_unresolved(self):
        with self.harness() as h:
            h.route(r'urlscan\.io/api/v1/search/', json=fixture_json('sfp_urlscan/search_domain.json'))
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual(['sf-481e9e1.hx.spiderfoot.net'], h.data('INTERNET_NAME_UNRESOLVED'))
            self.assertEqual([], h.data('INTERNET_NAME'))

    def test_handleEvent_parent_domain_result_should_emit_domain_name(self):
        data = {'results': [{
            'task': {'url': 'https://spiderfoot.net/'},
            'page': {'domain': 'spiderfoot.net', 'country': 'US', 'city': 'Ashburn', 'asn': 'AS13335', 'server': 'cloudflare'},
        }]}
        with self.harness(verify=False) as h:
            h.route(r'urlscan\.io/api/v1/search/', json=data)
            h.run('INTERNET_NAME', 'www.spiderfoot.net')
            self.assertEqual(['spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual(['spiderfoot.net'], h.data('DOMAIN_NAME'))
            self.assertEqual(['Ashburn, US'], h.data('GEOINFO'))

    def test_handleEvent_results_without_task_url_should_not_crash(self):
        data = {'results': [{'page': {'domain': 'a.spiderfoot.net'}, 'task': {}}, {'page': None}, 'junk']}
        with self.harness(verify=False) as h:
            h.route(r'urlscan\.io/api/v1/search/', json=data)
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual(['a.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual([], h.data('LINKED_URL_INTERNAL'))

    def test_handleEvent_empty_results_should_emit_nothing(self):
        with self.harness() as h:
            h.route(r'urlscan\.io/api/v1/search/', json={'results': [], 'total': 0, 'took': 3, 'has_more': False})
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_should_emit_nothing(self):
        with self.harness() as h:
            h.route(r'urlscan\.io/api/v1/search/', text='<html>oops</html>')
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))

    def test_handleEvent_bad_request_should_emit_nothing(self):
        with self.harness() as h:
            h.route(r'urlscan\.io/api/v1/search/', code=400, json={'message': 'Invalid query', 'status': 400})
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rate_limit_should_retry_once_then_succeed(self):
        with self.harness() as h:
            h.route(r'urlscan\.io/api/v1/search/', code=429, json={'message': 'Rate limit exceeded'},
                    headers={'X-Rate-Limit-Reset-After': '0'}, times=1)
            h.route(r'urlscan\.io/api/v1/search/', json=fixture_json('sfp_urlscan/search_domain.json'))
            h.dns_answer('A', 'sf-481e9e1.hx.spiderfoot.net', ['134.209.128.174'])
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual(2, len(h.requests))
            self.assertEqual(['sf-481e9e1.hx.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_persistent_rate_limit_should_set_errorState(self):
        with self.harness() as h:
            h.route(r'urlscan\.io/api/v1/search/', code=429, json={'message': 'Rate limit exceeded'},
                    headers={'X-Rate-Limit-Reset-After': '0'})
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))
            self.assertEqual(2, len(h.requests))
