# Fixtures (test/unit/modules/fixtures/sfp_censys/), prepared 2026-11-29:
#   host_docs_example.json      the "Example response" of GET /v3/global/asset/host/{ip} in
#                               https://docs.censys.com/reference/get-started (Step 5), verbatim
#   host_services.json          the example host record of https://docs.censys.com/docs/platform-host-dataset,
#                               with software, banner, operating_system, scan_time and endpoints[].http.headers
#                               filled in as the host OpenAPI schema (v3-globaldata-asset-host) defines them
#   error_unauthorized.json     real HTTP 401 body from api.platform.censys.io with a bad token
#   legacy_decommissioned.json  real HTTP 403 body now served by the old search.censys.io/api/v2/hosts endpoint
import unittest
from datetime import datetime, timezone
from unittest import mock

from modules.sfp_censys import sfp_censys
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

HOST = r'^https://api\.platform\.censys\.io/v3/global/asset/host/'
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc).timestamp()


class TestModuleCensys(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch('modules.sfp_censys.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch('modules.sfp_censys.time.time', return_value=NOW)
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_censys, self.default_options,
                             opts={**self.default_options, 'censys_api_key': 'pat', **opts},
                             target_value='137.220.232.142', target_type='IP_ADDRESS')

    def test_opts(self):
        module = sfp_censys()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_censys()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_censys()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_censys()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "400", "404", "422"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_censys()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["401", "402", "403", "429", "500", "502", "503"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_censys()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_censys()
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
        with self.harness(censys_api_key='') as h:
            self.assertEqual([], h.run('IP_ADDRESS', '137.220.232.142'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_host_lookup_uses_platform_api_with_bearer_token(self):
        with self.harness() as h:
            h.route(HOST + r'137\.220\.232\.142$', json=fixture_json('sfp_censys/host_services.json'))
            h.run('IP_ADDRESS', '137.220.232.142')
            req = h.requests[0]
            self.assertEqual('https://api.platform.censys.io/v3/global/asset/host/137.220.232.142', req['url'])
            self.assertEqual('Bearer pat', req['headers']['Authorization'])
            self.assertEqual('application/vnd.censys.api.v3.host.v1+json', req['headers']['Accept'])

    def test_organization_id_is_sent_as_query_parameter(self):
        with self.harness(censys_organization_id='11111111-2222-3333-4444-555555555555') as h:
            h.route(HOST, json=fixture_json('sfp_censys/host_docs_example.json'))
            h.run('IP_ADDRESS', '137.220.232.142')
            self.assertTrue(h.requests[0]['url'].endswith('?organization_id=11111111-2222-3333-4444-555555555555'))

    def test_host_services_become_events(self):
        with self.harness() as h:
            h.route(HOST + r'137\.220\.232\.142$', json=fixture_json('sfp_censys/host_services.json'))
            events = h.run('IP_ADDRESS', '137.220.232.142')

            self.assertEqual([
                'RAW_RIR_DATA', 'GEOINFO', 'BGP_AS_MEMBER', 'NETBLOCK_MEMBER',
                'TCP_PORT_OPEN', 'TCP_PORT_OPEN', 'WEBSERVER_HTTPHEADERS', 'UDP_PORT_OPEN',
                'SOFTWARE_USED', 'SOFTWARE_USED', 'TCP_PORT_OPEN_BANNER', 'OPERATING_SYSTEM',
            ], [e.eventType for e in events])
            self.assertEqual(['Tokyo, Tokyo, 101-8656, Japan, Asia'], h.data('GEOINFO'))
            self.assertEqual(['152194'], h.data('BGP_AS_MEMBER'))
            self.assertEqual(['137.220.232.0/24'], h.data('NETBLOCK_MEMBER'))
            # Port 8080 was last scanned in 2024, older than age_limit_days=90.
            self.assertEqual(['137.220.232.142:22', '137.220.232.142:443'], h.data('TCP_PORT_OPEN'))
            self.assertEqual(['137.220.232.142:443'], h.data('UDP_PORT_OPEN'))
            self.assertEqual(['{"Server": "nginx/1.24.0", "Content-Type": "text/html"}'], h.data('WEBSERVER_HTTPHEADERS'))
            self.assertEqual('137.220.232.142', h.emitted('WEBSERVER_HTTPHEADERS')[0].actualSource)
            self.assertEqual(['F5 nginx 1.24.0', 'OpenBSD OpenSSH 8.9p1'], h.data('SOFTWARE_USED'))
            self.assertEqual(['SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10'], h.data('TCP_PORT_OPEN_BANNER'))
            self.assertEqual(['Canonical Ubuntu Linux 22.04'], h.data('OPERATING_SYSTEM'))
            self.assertIn('"ip": "137.220.232.142"', h.data('RAW_RIR_DATA')[0])
            for e in events:
                self.assertEqual('IP_ADDRESS', e.sourceEvent.eventType)

    def test_docs_example_with_age_limit_disabled(self):
        with self.harness(age_limit_days=0) as h:
            h.route(HOST, json=fixture_json('sfp_censys/host_docs_example.json'))
            h.run('IP_ADDRESS', '47.33.210.14')
            self.assertEqual(['47.33.210.14:7547'], h.data('TCP_PORT_OPEN'))
            self.assertEqual(['20115'], h.data('BGP_AS_MEMBER'))
            self.assertEqual(['47.33.192.0/19'], h.data('NETBLOCK_MEMBER'))
            self.assertEqual(['Mount Pleasant, Michigan, 48858, United States, North America'], h.data('GEOINFO'))
            self.assertEqual([], h.data('SOFTWARE_USED'))

    def test_docs_example_old_services_are_skipped(self):
        with self.harness() as h:
            h.route(HOST, json=fixture_json('sfp_censys/host_docs_example.json'))
            h.run('IP_ADDRESS', '47.33.210.14')
            # The CWMP service was scanned in March 2025.
            self.assertEqual([], h.data('TCP_PORT_OPEN'))
            self.assertEqual(['20115'], h.data('BGP_AS_MEMBER'))

    def test_netblock_creates_ip_parent_events(self):
        with self.harness() as h:
            h.route(HOST + r'137\.220\.232\.142$', json=fixture_json('sfp_censys/host_services.json'))
            h.route(HOST, text='{"title": "Not Found", "status": 404, "detail": "No host found"}', code=404)
            h.run('NETBLOCK_OWNER', '137.220.232.140/30')
            self.assertEqual(4, len(h.requests))
            self.assertEqual(['137.220.232.142'], h.data('IP_ADDRESS'))
            ip_evt = h.emitted('IP_ADDRESS')[0]
            self.assertIs(ip_evt, h.emitted('GEOINFO')[0].sourceEvent)
            self.assertFalse(h.module.errorState)

    def test_emitted_types_are_declared(self):
        with self.harness() as h:
            h.route(HOST + r'137\.220\.232\.142$', json=fixture_json('sfp_censys/host_services.json'))
            h.route(HOST, text='{"title": "Not Found", "status": 404, "detail": "No host found"}', code=404)
            h.run('NETBLOCK_OWNER', '137.220.232.140/30')
            self.assertIn('IP_ADDRESS', h.types())
            self.assertLessEqual(h.types(), set(h.module.producedEvents()))

    def test_ipv6_netblock_member(self):
        data = fixture_json('sfp_censys/host_docs_example.json')
        data['result']['resource']['autonomous_system']['bgp_prefix'] = '2001:db8::/32'
        with self.harness() as h:
            h.route(HOST, json=data)
            h.run('IPV6_ADDRESS', '2001:db8::1')
            self.assertEqual('https://api.platform.censys.io/v3/global/asset/host/2001:db8::1', h.requests[0]['url'])
            self.assertEqual(['2001:db8::/32'], h.data('NETBLOCKV6_MEMBER'))

    def test_invalid_token_sets_errorState(self):
        with self.harness() as h:
            h.route(HOST, text=fixture_text('sfp_censys/error_unauthorized.json'), code=401)
            self.assertEqual([], h.run('IP_ADDRESS', '137.220.232.142'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '137.220.232.143'))
            self.assertEqual(1, len(h.requests))

    def test_not_found_emits_nothing(self):
        with self.harness() as h:
            h.route(HOST, text='{"title": "Not Found", "status": 404, "detail": "No host found"}', code=404)
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.1'))
            self.assertFalse(h.module.errorState)

    def test_malformed_and_unexpected_bodies_emit_nothing(self):
        for body in ('not json', '[]', '{"result": null}', '{"error": "boom"}', '{"result": {"resource": "x"}}'):
            with self.subTest(body=body), self.harness() as h:
                h.route(HOST, text=body)
                self.assertEqual([], h.run('IP_ADDRESS', '137.220.232.142'))
