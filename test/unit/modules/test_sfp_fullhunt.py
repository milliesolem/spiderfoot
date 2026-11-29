# Fixtures (sfp_fullhunt/), taken 2026-11-29:
#   domain_details_docs_example.json - the documented reply of GET /api/v1/domain/kaspersky.com/details
#       from api-docs.fullhunt.io (Wayback snapshot 20250520133542). The current docs at
#       https://docs.fullhunt.io/api/domain-apis describe the same endpoint and X-API-KEY header
#       without repeating the example.
#   error_401.json - real reply of https://fullhunt.io/api/v1/domain/spiderfoot.net/details without a key.
import unittest


from modules.sfp_fullhunt import sfp_fullhunt
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://fullhunt\.io/api/v1/domain/kaspersky\.com/details$'


class TestModuleFullhunt(unittest.TestCase):

    def test_opts(self):
        module = sfp_fullhunt()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_fullhunt()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_fullhunt()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_fullhunt()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "400", "404"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_fullhunt()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["401", "403", "429"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_fullhunt()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_fullhunt()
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

    def harness(self, **opts):
        return ModuleHarness(sfp_fullhunt, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', **opts},
                             target_value='kaspersky.com', target_type='INTERNET_NAME')

    def test_handleEvent_should_parse_domain_details(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_fullhunt/domain_details_docs_example.json'))
            h.dns_answer('A', 's331.cloud.kaspersky.com', ['101.46.138.76'])
            h.run('DOMAIN_NAME', 'kaspersky.com')

            self.assertEqual(['s331.cloud.kaspersky.com'], h.data('INTERNET_NAME'))
            self.assertEqual(['s331.cloud.kaspersky.com:8000', 's331.cloud.kaspersky.com:8080',
                              's331.cloud.kaspersky.com:8081', 's331.cloud.kaspersky.com:9443'],
                             h.data('TCP_PORT_OPEN'))
            self.assertEqual([], h.data('PROVIDER_DNS'))
            self.assertEqual([], h.data('PROVIDER_MAIL'))
            self.assertEqual([], h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))
            self.assertEqual('k', h.requests[0]['headers']['X-API-KEY'])

    def test_handleEvent_should_report_dns_providers_and_cnames(self):
        host = {'host': 'www.kaspersky.com', 'network_ports': [443],
                'dns': {'a': ['185.85.15.26'], 'cname': ['www.kaspersky.com.edgekey.net.'],
                        'mx': ['mx1.kaspersky.com.', 'mx1.kaspersky.com.'], 'ns': ['ns1.kaspersky-labs.net.']}}
        with self.harness() as h:
            h.route(API, json={'domain': 'kaspersky.com', 'hosts': [host, 'junk'], 'status': 200, 'message': ''})
            h.dns_answer('A', 'www.kaspersky.com', ['185.85.15.26'])
            h.dns_answer('A', 'mx1.kaspersky.com', ['185.85.15.27'])
            h.dns_answer('A', 'ns1.kaspersky-labs.net', ['185.85.15.28'])
            h.run('DOMAIN_NAME', 'kaspersky.com')

            self.assertEqual(['mx1.kaspersky.com'], h.data('PROVIDER_MAIL'))
            self.assertEqual(['ns1.kaspersky-labs.net'], h.data('PROVIDER_DNS'))
            self.assertEqual(['mx1.kaspersky.com', 'www.kaspersky.com'], sorted(h.data('INTERNET_NAME')))
            self.assertEqual(['ns1.kaspersky-labs.net'], h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual(['www.kaspersky.com.edgekey.net'], h.data('AFFILIATE_INTERNET_NAME_UNRESOLVED'))
            self.assertEqual(['www.kaspersky.com:443'], h.data('TCP_PORT_OPEN'))

    def test_handleEvent_unauthorized_should_set_errorState(self):
        with self.harness() as h:
            h.route(r'^https://fullhunt\.io/api/', code=401, text=fixture_text('sfp_fullhunt/error_401.json'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'kaspersky.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('DOMAIN_NAME', 'kaspersky.ru'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_no_hosts_should_emit_nothing(self):
        with self.harness() as h:
            h.route(API, json={'domain': 'kaspersky.com', 'hosts': None, 'status': 200, 'message': ''})
            self.assertEqual([], h.run('DOMAIN_NAME', 'kaspersky.com'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_should_emit_nothing(self):
        with self.harness() as h:
            h.route(API, text='<html>Bad Gateway</html>', code=502)
            self.assertEqual([], h.run('DOMAIN_NAME', 'kaspersky.com'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_without_api_key_should_not_query(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'kaspersky.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
