# Fixtures (sfp_leakix/), taken 2026-11-29 from the official API documentation:
#   domain_docs_example.json - "Successful response" of GET /domain/:domain,
#                              https://docs.leakix.net/docs/api/domain/
#   l9event_docs_example.json - l9event schema example, https://docs.leakix.net/docs/api/l9format/
#   error_401.json            - real reply of https://leakix.net/host/1.1.1.1 without an api-key header.
import unittest

from modules.sfp_leakix import sfp_leakix
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text


class TestModuleLeakix(unittest.TestCase):

    def test_opts(self):
        module = sfp_leakix()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_leakix()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_leakix()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_leakix()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "404"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_leakix()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["401", "402", "403", "429", "500", "502", "503"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_leakix()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def harness(self, target='leakix.org', **opts):
        return ModuleHarness(sfp_leakix, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', 'delay': 0, **opts},
                             target_value=target, target_type='INTERNET_NAME')

    def test_handleEvent_domain_should_parse_l9format_services(self):
        with self.harness() as h:
            h.route(r'^https://leakix\.net/domain/leakix\.org$', json=fixture_json('sfp_leakix/domain_docs_example.json'))
            h.dns_answer('A', 'leakix.org', ['157.90.211.37'])
            h.run('DOMAIN_NAME', 'leakix.org')

            self.assertEqual(['leakix.org'], h.data('INTERNET_NAME'))
            self.assertEqual(['157.90.211.37'], h.data('IP_ADDRESS'))
            self.assertEqual(['157.90.211.37:443'], h.data('TCP_PORT_OPEN'))
            self.assertEqual(['nginx/1.19.0'], h.data('WEBSERVER_BANNER'))
            self.assertEqual(['nginx 1.19.0'], h.data('SOFTWARE_USED'))
            self.assertEqual(['Germany'], h.data('GEOINFO'))
            self.assertEqual([], h.data('OPERATING_SYSTEM'))
            self.assertEqual([], h.data('LEAKSITE_CONTENT'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

            # GEOINFO hangs off the IP address, which hangs off the host name.
            geo = h.emitted('GEOINFO')[0]
            self.assertEqual('IP_ADDRESS', geo.sourceEvent.eventType)
            self.assertEqual('INTERNET_NAME', geo.sourceEvent.sourceEvent.eventType)

            req = h.requests[0]
            self.assertEqual('k', req['headers']['api-key'])
            self.assertEqual('application/json', req['headers']['Accept'])

    def test_handleEvent_host_should_emit_leaks_and_software(self):
        event = fixture_json('sfp_leakix/l9event_docs_example.json')
        service = dict(event, event_type='service')
        with self.harness(target='example.com') as h:
            h.route(r'^https://leakix\.net/host/127\.0\.0\.1$', json={'Services': [service], 'Leaks': [event]})
            h.run('IP_ADDRESS', '127.0.0.1')

            self.assertEqual(['127.0.0.1:8080'], h.data('TCP_PORT_OPEN'))
            self.assertEqual(['Apache'], h.data('WEBSERVER_BANNER'))
            self.assertEqual(['Apache 2.2.4'], h.data('SOFTWARE_USED'))
            self.assertEqual(['Ubuntu'], h.data('OPERATING_SYSTEM'))
            self.assertEqual(['GET /... qwerqwer'], h.data('LEAKSITE_CONTENT'))
            # Host lookups do not re-emit the queried address, and the empty geoip block is ignored.
            self.assertEqual([], h.data('IP_ADDRESS'))
            self.assertEqual([], h.data('INTERNET_NAME'))
            self.assertEqual([], h.data('GEOINFO'))

    def test_handleEvent_web_leak_on_foreign_host_is_discarded(self):
        event = fixture_json('sfp_leakix/l9event_docs_example.json')
        with self.harness(target='spiderfoot.net') as h:
            h.route(r'^https://leakix\.net/host/', json={'Services': None, 'Leaks': [event]})
            h.run('IP_ADDRESS', '127.0.0.1')
            # site1.example.com is not part of the target: likely a co-hosted site.
            self.assertEqual([], h.data('LEAKSITE_CONTENT'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_handleEvent_legacy_service_shape_still_parsed(self):
        legacy = {'Services': [{'ip': '192.0.2.5', 'host': 'www.leakix.org', 'port': '80',
                                'headers': {'Server': ['Apache/2.4.1']},
                                'software': {'name': 'Apache', 'version': '2.4.1', 'os': 'Debian'}}],
                  'Leaks': [{'type': 'tcp', 'host': '192.0.2.5', 'data': 'redis INFO dump'}]}
        with self.harness(verify=False) as h:
            h.route(r'^https://leakix\.net/domain/leakix\.org$', json=legacy)
            h.run('DOMAIN_NAME', 'leakix.org')
            self.assertEqual(['www.leakix.org'], h.data('INTERNET_NAME'))
            self.assertEqual(['Apache/2.4.1'], h.data('WEBSERVER_BANNER'))
            self.assertEqual(['Apache 2.4.1'], h.data('SOFTWARE_USED'))
            self.assertEqual(['Debian'], h.data('OPERATING_SYSTEM'))
            self.assertEqual(['redis INFO dump'], h.data('LEAKSITE_CONTENT'))

    def test_handleEvent_not_found_should_emit_nothing(self):
        with self.harness() as h:
            h.route(r'^https://leakix\.net/domain/', code=404, json=None, text='')
            self.assertEqual([], h.run('DOMAIN_NAME', 'leakix.org'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_null_services_and_leaks_should_emit_nothing(self):
        # Documented reply when nothing is known: both lists null.
        with self.harness() as h:
            h.route(r'^https://leakix\.net/host/', json={'Services': None, 'Leaks': None})
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.1'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_should_emit_nothing(self):
        with self.harness() as h:
            h.route(r'^https://leakix\.net/domain/', text='<html>maintenance</html>')
            self.assertEqual([], h.run('DOMAIN_NAME', 'leakix.org'))

    def test_handleEvent_invalid_key_should_set_errorState(self):
        with self.harness() as h:
            h.route(r'^https://leakix\.net/', code=401, text=fixture_text('sfp_leakix/error_401.json'))
            self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '1.0.0.1'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_rate_limit_is_retried_after_x_limited_for(self):
        with self.harness() as h:
            h.route(r'^https://leakix\.net/domain/', code=429, text='', headers={'x-limited-for': '1.5ms'}, times=1)
            h.route(r'^https://leakix\.net/domain/', json=fixture_json('sfp_leakix/domain_docs_example.json'))
            h.dns_answer('A', 'leakix.org', ['157.90.211.37'])
            h.run('DOMAIN_NAME', 'leakix.org')
            self.assertEqual(2, len(h.requests))
            self.assertEqual(['157.90.211.37:443'], h.data('TCP_PORT_OPEN'))
            self.assertFalse(h.module.errorState)

    def test_retryAfter_parses_header(self):
        module = sfp_leakix()
        self.assertAlmostEqual(0.34424, module.retryAfter({'x-limited-for': '344.24ms'}))
        self.assertEqual(2.0, module.retryAfter({'x-limited-for': '2s'}))
        self.assertEqual(10, module.retryAfter({'x-limited-for': '90s'}))
        self.assertIsNone(module.retryAfter({'x-limited-for': 'soon'}))
        self.assertIsNone(module.retryAfter({}))

    def test_handleEvent_without_api_key_should_not_query(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'leakix.org'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
