# Fixtures (sfp_projectdiscovery/), taken 2026-11-29:
#   subdomains_docs_example.json - the subdomains of the documented `chaos -d uber.com` run
#       (https://docs.projectdiscovery.io/opensource/chaos/running) in the wire format the API
#       returns and chaos-client (pkg/chaos/chaos.go GetSubdomains) parses: labels relative to "domain".
#   The 401 and 400 bodies are the real replies of https://dns.projectdiscovery.io/dns/spiderfoot.net/subdomains
#   without a key and with an invalid key.
import unittest


from modules.sfp_projectdiscovery import sfp_projectdiscovery
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

API = r'^https://dns\.projectdiscovery\.io/dns/uber\.com/subdomains$'


class TestModuleProjectdiscovery(unittest.TestCase):

    def test_opts(self):
        module = sfp_projectdiscovery()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_projectdiscovery()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_projectdiscovery()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_projectdiscovery()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_projectdiscovery()
        module.setup(sf, dict())

        target_value = "example target value"
        target_type = "IP_ADDRESS"
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = "ROOT"
        event_data = "example data"
        event_module = ""
        source_event = ""
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def harness(self, **opts):
        return ModuleHarness(sfp_projectdiscovery, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', **opts},
                             target_value='uber.com', target_type='INTERNET_NAME')

    def test_handleEvent_should_emit_subdomains(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_projectdiscovery/subdomains_docs_example.json'))
            for host in ['restaurants.uber.com', 'eng.uber.com', 'dca1.cfe.uber.com']:
                h.dns_answer('A', host, ['104.36.192.1'])
            h.run('DOMAIN_NAME', 'uber.com')

            self.assertEqual(['restaurants.uber.com', 'dca1.cfe.uber.com', 'eng.uber.com'], h.data('INTERNET_NAME'))
            unresolved = h.data('INTERNET_NAME_UNRESOLVED')
            self.assertEqual(14, len(unresolved))
            self.assertIn('kiosk-home-staging.uber.com', unresolved)
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))
            self.assertEqual('k', h.requests[0]['headers']['Authorization'])

    def test_handleEvent_apex_and_wildcard_labels(self):
        with self.harness(verify=False) as h:
            h.route(API, json={'domain': 'uber.com', 'subdomains': ['', '*.dev', 'WWW', 'www', None], 'count': 5})
            h.run('DOMAIN_NAME', 'uber.com')
            self.assertEqual(['dev.uber.com', 'www.uber.com'], h.data('INTERNET_NAME'))

    def test_handleEvent_unauthorized_should_set_errorState(self):
        body = {'error': 'unauthorized', 'message': 'get access token here https://cloud.projectdiscovery.io'}
        with self.harness() as h:
            h.route(API, code=401, json=body)
            self.assertEqual([], h.run('DOMAIN_NAME', 'uber.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('DOMAIN_NAME', 'ubereats.com'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_invalid_token_should_set_errorState(self):
        with self.harness() as h:
            h.route(API, code=400, json={'valid': False, 'message': 'invalid pdcp_api_token in request body'})
            self.assertEqual([], h.run('DOMAIN_NAME', 'uber.com'))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_malformed_json_should_emit_nothing(self):
        with self.harness() as h:
            h.route(API, text='<html>upstream error</html>')
            self.assertEqual([], h.run('DOMAIN_NAME', 'uber.com'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_without_api_key_should_not_query(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'uber.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
