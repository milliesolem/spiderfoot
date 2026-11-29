# Fixtures (test/unit/modules/fixtures/sfp_metadefender/), prepared 2026-11-29 without a key:
#   ip_101.200.81.187.json      GET /v4/ip/{ip} reply: the "new format" example of the OPSWAT V4 migration guide
#                               (https://www.opswat.com/docs/mdcloud/v-4/integrations/v4-migration-guide) completed
#                               with the per-source example and status codes of
#                               https://www.opswat.com/docs/mdcloud/operation/analyzing-ips-with-metadefender-cloud
#                               (0 allowlisted, 1 blocklisted, 3 failed, 5 unknown) and a geo_info block
#   domain_spiderfoot.net.json  GET /v4/domain/{domain} reply in the same lookup_results format, illustrative values
#   error_unauthorized.json     real HTTP 401 body from api.metadefender.com/v4/ip/8.8.8.8 with a bad key
import unittest
from unittest import mock

from modules.sfp_metadefender import sfp_metadefender
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://api\.metadefender\.com/v4/'


class TestModuleMetadefender(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch('modules.sfp_metadefender.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_metadefender, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_opts(self):
        module = sfp_metadefender()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_metadefender()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_metadefender()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_metadefender()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "404"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_metadefender()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        # TODO http_codes = ["401", "402", "403", "429", "500", "502", "503"]
        http_codes = ["401", "429"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_metadefender()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_metadefender()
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

    def test_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('IP_ADDRESS', '101.200.81.187'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_ip_reported_only_by_blocklisting_sources(self):
        with self.harness() as h:
            h.route(API + r'ip/101\.200\.81\.187$', json=fixture_json('sfp_metadefender/ip_101.200.81.187.json'))
            events = h.run('IP_ADDRESS', '101.200.81.187')

            self.assertEqual('k', h.requests[0]['headers']['apikey'])
            # The trustworthy (allowlisting), unknown and failed sources are not reported.
            descr = "zeustracker.abuse.ch [101.200.81.187]\n - Assessment: botnet, zeus"
            self.assertEqual(['GEOINFO', 'MALICIOUS_IPADDR', 'BLACKLISTED_IPADDR'], [e.eventType for e in events])
            self.assertEqual(['Beijing, China', descr, descr], [e.data for e in events])

    def test_domain_reported_only_by_blocklisting_sources(self):
        with self.harness() as h:
            h.route(API + r'domain/spiderfoot\.net$', json=fixture_json('sfp_metadefender/domain_spiderfoot.net.json'))
            events = h.run('INTERNET_NAME', 'spiderfoot.net')
            descr = "openphish.com [spiderfoot.net]\n - Assessment: phishing"
            self.assertEqual(['MALICIOUS_INTERNET_NAME', 'BLACKLISTED_INTERNET_NAME'], [e.eventType for e in events])
            self.assertEqual([descr, descr], [e.data for e in events])

    def test_sources_without_status_fall_back_to_assessment(self):
        data = {'lookup_results': {'sources': [
            {'provider': 'a.example', 'assessment': 'trustworthy'},
            {'provider': 'b.example', 'assessment': 'spam'},
            {'provider': 'c.example', 'assessment': ''},
        ]}}
        with self.harness() as h:
            h.route(API, json=data)
            h.run('INTERNET_NAME', 'www.spiderfoot.net')
            self.assertEqual(['b.example [www.spiderfoot.net]\n - Assessment: spam'], h.data('MALICIOUS_INTERNET_NAME'))

    def test_clean_ip_with_partial_geo_info(self):
        data = {'address': '8.8.8.8', 'lookup_results': {'detected_by': 0, 'sources': [
            {'provider': 'webroot.com', 'assessment': 'trustworthy', 'status': 0}]},
            'geo_info': {'country': {'code': 'US', 'name': 'United States'}}}
        with self.harness() as h:
            h.route(API, json=data)
            events = h.run('IP_ADDRESS', '8.8.8.8')
            self.assertEqual(['GEOINFO'], [e.eventType for e in events])
            self.assertEqual(['United States'], h.data('GEOINFO'))

    def test_not_found_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json={'error': {'code': 404003, 'messages': ['Not found']}}, code=404)
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertFalse(h.module.errorState)

    def test_unauthorized_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_metadefender/error_unauthorized.json'), code=401)
            self.assertEqual([], h.run('IP_ADDRESS', '101.200.81.187'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '101.200.81.188'))
            self.assertEqual(1, len(h.requests))

    def test_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text='not json')
            self.assertEqual([], h.run('IP_ADDRESS', '101.200.81.187'))
