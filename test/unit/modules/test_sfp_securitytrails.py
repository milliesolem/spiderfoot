# Fixtures (sfp_securitytrails/), taken 2026-11-29 from the response examples in the OpenAPI
# definitions at https://docs.securitytrails.com (llms.txt index):
#   subdomains_docs_example.json   - GET /v1/domain/{hostname}/subdomains (reference/list-subdomains-old-1)
#   domains_list_docs_example.json - POST /v1/domains/list (reference/search-old-1)
#   "Please check user credentials" is the real HTTP 401 body for any request without a valid APIKEY.
import json
import unittest
from unittest import mock


from modules.sfp_securitytrails import sfp_securitytrails
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', '// ===END ICANN DOMAINS===']

SUBDOMAINS = r'^https://api\.securitytrails\.com/v1/domain/oracle\.com/subdomains$'
SEARCH = r'^https://api\.securitytrails\.com/v1/domains/list\?page='


class TestModuleSecuritytrails(unittest.TestCase):

    def test_opts(self):
        module = sfp_securitytrails()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_securitytrails()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_securitytrails()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_securitytrails()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_securitytrails()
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

    def harness(self, target='spiderfoot.net', **opts):
        return ModuleHarness(sfp_securitytrails, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k', **opts},
                             target_value=target, target_type='INTERNET_NAME')

    def test_handleEvent_domain_should_emit_subdomains(self):
        with self.harness(target='oracle.com') as h:
            h.route(SUBDOMAINS, json=fixture_json('sfp_securitytrails/subdomains_docs_example.json'))
            h.run('DOMAIN_NAME', 'oracle.com')
            self.assertEqual(['api.oracle.com', 'em.oracle.com', 'mail.oracle.com', 'www.oracle.com'],
                             h.data('INTERNET_NAME'))
            self.assertEqual('k', h.requests[0]['headers']['APIKEY'])
            self.assertEqual('GET', h.requests[0]['method'])

    def test_handleEvent_ip_should_emit_hosting_providers_and_cohosts(self):
        with self.harness() as h:
            h.route(SEARCH + r'1$', json=fixture_json('sfp_securitytrails/domains_list_docs_example.json'), method='POST')
            h.dns_answer('A', 'stackoverflow.com', ['198.51.100.7'])
            h.dns_answer('A', 'stackovercode.com', ['203.0.113.9'])
            h.run('IP_ADDRESS', '198.51.100.7')

            self.assertEqual(['Fastly', 'Cloudflare Inc'], h.data('PROVIDER_HOSTING'))
            self.assertEqual(['stackoverflow.com'], h.data('CO_HOSTED_SITE'))
            req = h.requests[0]
            self.assertEqual('POST', req['method'])
            self.assertEqual({'filter': {'ipv4': '198.51.100.7'}}, json.loads(req['postData']))
            self.assertEqual('application/json', req['headers']['Content-Type'])

    def test_handleEvent_ipv6_uses_ipv6_filter(self):
        with self.harness(verify=False) as h:
            h.route(SEARCH, json=fixture_json('sfp_securitytrails/domains_list_docs_example.json'), method='POST')
            h.run('IPV6_ADDRESS', '2001:db8::1')
            self.assertEqual({'filter': {'ipv6': '2001:db8::1'}}, json.loads(h.requests[0]['postData']))
            self.assertEqual(['stackoverflow.com', 'stackovercode.com'], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_netblock_verifies_hosts_inside_the_range(self):
        with self.harness() as h:
            h.route(SEARCH, json=fixture_json('sfp_securitytrails/domains_list_docs_example.json'), method='POST')
            h.dns_answer('A', 'stackoverflow.com', ['151.101.0.69'])
            h.dns_answer('A', 'stackovercode.com', ['104.21.1.1'])
            h.run('NETBLOCK_OWNER', '151.101.0.0/24')
            self.assertEqual({'filter': {'ipv4': '151.101.0.0/24'}}, json.loads(h.requests[0]['postData']))
            self.assertEqual(['stackoverflow.com'], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_email_should_emit_affiliates(self):
        with self.harness() as h:
            h.route(SEARCH, json=fixture_json('sfp_securitytrails/domains_list_docs_example.json'), method='POST')
            h.run('EMAILADDR', 'hostmaster@stackoverflow.com')
            self.assertEqual({'filter': {'whois_email': 'hostmaster@stackoverflow.com'}},
                             json.loads(h.requests[0]['postData']))
            self.assertEqual(['stackoverflow.com', 'stackovercode.com'], h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual(['stackoverflow.com', 'stackovercode.com'], h.data('AFFILIATE_DOMAIN_NAME'))

    def test_handleEvent_email_domains_of_the_target_are_not_affiliates(self):
        with self.harness(target='stackoverflow.com') as h:
            h.route(SEARCH, json=fixture_json('sfp_securitytrails/domains_list_docs_example.json'), method='POST')
            h.run('EMAILADDR', 'hostmaster@stackoverflow.com')
            self.assertEqual(['stackoverflow.com'], h.data('INTERNET_NAME'))
            self.assertEqual(['stackoverflow.com'], h.data('DOMAIN_NAME'))
            self.assertEqual(['stackovercode.com'], h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual(['stackovercode.com'], h.data('AFFILIATE_DOMAIN_NAME'))

    def test_handleEvent_search_is_paginated(self):
        def page(n, count):
            return {'record_count': 150, 'records': [{'domain': f'site{n}-{i}.com', 'host_providers': []} for i in range(count)]}

        with self.harness(verify=False) as h, mock.patch('modules.sfp_securitytrails.time.sleep'):
            h.route(SEARCH + r'1$', json=page(1, 100), method='POST')
            h.route(SEARCH + r'2$', json=page(2, 50), method='POST')
            h.run('IP_ADDRESS', '198.51.100.7')
            self.assertEqual(2, len(h.requests))
            self.assertEqual(100, len(h.data('CO_HOSTED_SITE')))
            self.assertEqual('site1-0.com', h.data('CO_HOSTED_SITE')[0])

    def test_handleEvent_max_pages_limits_pagination(self):
        records = {'record_count': 1000, 'records': [{'domain': f'site{i}.com'} for i in range(100)]}
        with self.harness(verify=False, max_pages=1) as h:
            h.route(SEARCH, json=records, method='POST')
            h.run('IP_ADDRESS', '198.51.100.7')
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_rejected_key_should_set_errorState(self):
        with self.harness(target='oracle.com') as h:
            h.route(r'^https://api\.securitytrails\.com/', code=401, text='Please check user credentials')
            self.assertEqual([], h.run('DOMAIN_NAME', 'oracle.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '198.51.100.7'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_usage_exceeded_should_set_errorState(self):
        with self.harness() as h:
            h.route(SEARCH, code=429, json={'message': "You've exceeded the usage limits for your account."})
            self.assertEqual([], h.run('IP_ADDRESS', '198.51.100.7'))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_invalid_input_should_not_set_errorState(self):
        with self.harness(target='oracle.com') as h:
            h.route(SUBDOMAINS, code=400, json={'message': 'The requested domain has invalid characters'})
            self.assertEqual([], h.run('DOMAIN_NAME', 'oracle.com'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_should_emit_nothing(self):
        with self.harness(target='oracle.com') as h:
            h.route(SUBDOMAINS, text='<html>Bad Gateway</html>')
            self.assertEqual([], h.run('DOMAIN_NAME', 'oracle.com'))

    def test_handleEvent_without_api_key_should_not_query(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'oracle.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)

    def test_handleEvent_search_not_in_plan_keeps_subdomain_lookups(self):
        with self.harness(target='oracle.com') as h:
            h.route(SEARCH, code=403, json={'message': 'You are not allowed to access this endpoint'})
            h.route(SUBDOMAINS, json=fixture_json('sfp_securitytrails/subdomains_docs_example.json'))
            self.assertEqual([], h.run('IP_ADDRESS', '198.51.100.7'))
            self.assertFalse(h.module.errorState)
            self.assertEqual([], h.run('EMAILADDR', 'hostmaster@oracle.com'))
            h.run('DOMAIN_NAME', 'oracle.com')
            self.assertEqual(4, len(h.data('INTERNET_NAME')))
            # The e-mail lookup did not try the search endpoint again.
            self.assertEqual(2, len(h.requests))
