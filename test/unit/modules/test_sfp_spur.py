# Fixtures (test/unit/modules/fixtures/sfp_spur/). spur.us is commercial, no token was available:
#   context_vpn_doc_example.json  the GET /v2/context/:ip example response published at
#                                 https://docs.spur.us/context-api (read 2026-11-29)
#   context_no_tunnels.json       the same v2 schema for an address without tunnels or risks
#   unauthenticated.json          real HTTP 401 body of https://api.spur.us/v2/context/8.8.8.8 with a bad
#                                 Token header, captured 2026-11-29
import json
import unittest

from modules.sfp_spur import sfp_spur
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://api\.spur\.us/v2/context/'
VPN_DESC = ('spur.us [89.39.106.191]\nTunnels : VPN\nOperators : PROTON_VPN\n'
            'Risks : CALLBACK_PROXY, TUNNEL, GEO_MISMATCH')


class TestModuleSpur(unittest.TestCase):

    def test_opts(self):
        module = sfp_spur()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_spur()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_spur()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_spur()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_spur()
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

    def harness(self, target='89.39.106.191', target_type='IP_ADDRESS', **opts):
        return ModuleHarness(sfp_spur, self.default_options,
                             opts={**self.default_options, 'api_key': 'tok', **opts},
                             target_value=target, target_type=target_type)

    def test_handleEvent_vpn_exit_is_reported(self):
        fixture = fixture_json('sfp_spur/context_vpn_doc_example.json')
        with self.harness() as h:
            h.route(API + r'89\.39\.106\.191$', json=fixture)

            h.run('IP_ADDRESS', '89.39.106.191')

            self.assertEqual([], h.unmatched)
            self.assertEqual('tok', h.requests[0]['headers']['Token'])
            self.assertEqual(['Amsterdam, North Holland, NL'], h.data('GEOINFO'))
            self.assertEqual(['WorldStream B.V.'], h.data('COMPANY_NAME'))
            self.assertEqual(['89.39.106.191'], h.data('VPN_HOST'))
            self.assertEqual([VPN_DESC], h.data('MALICIOUS_IPADDR'))
            self.assertEqual(fixture, json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertEqual({'RAW_RIR_DATA', 'GEOINFO', 'COMPANY_NAME', 'VPN_HOST', 'MALICIOUS_IPADDR'}, h.types())

    def test_handleEvent_proxy_and_tor_tunnels_map_to_descriptors(self):
        fixture = fixture_json('sfp_spur/context_vpn_doc_example.json')
        fixture['tunnels'] = [{'anonymous': True, 'type': 'TOR'}, {'operator': 'OXYLABS_PROXY', 'type': 'PROXY'}]
        with self.harness() as h:
            h.route(API, json=fixture)

            h.run('IP_ADDRESS', '89.39.106.191')

            self.assertEqual(['89.39.106.191'], h.data('PROXY_HOST'))
            self.assertEqual(['89.39.106.191'], h.data('TOR_EXIT_NODE'))
            self.assertEqual([], h.data('VPN_HOST'))
            self.assertEqual(['spur.us [89.39.106.191]\nTunnels : PROXY, TOR\nOperators : OXYLABS_PROXY\n'
                              'Risks : CALLBACK_PROXY, TUNNEL, GEO_MISMATCH'], h.data('MALICIOUS_IPADDR'))

    def test_handleEvent_clean_address_reports_context_only(self):
        with self.harness(target='8.8.8.8') as h:
            h.route(API + r'8\.8\.8\.8$', json=fixture_json('sfp_spur/context_no_tunnels.json'))

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual(['Mountain View, California, US'], h.data('GEOINFO'))
            self.assertEqual(['Google LLC'], h.data('COMPANY_NAME'))
            self.assertEqual({'RAW_RIR_DATA', 'GEOINFO', 'COMPANY_NAME'}, h.types())

    def test_handleEvent_affiliate_gets_affiliate_finding_only(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_spur/context_vpn_doc_example.json'))

            h.run('AFFILIATE_IPADDR', '89.39.106.191')

            self.assertEqual([VPN_DESC], h.data('MALICIOUS_AFFILIATE_IPADDR'))
            self.assertEqual({'RAW_RIR_DATA', 'MALICIOUS_AFFILIATE_IPADDR'}, h.types())

    def test_handleEvent_netblock_parents_findings_on_ip_events(self):
        with self.harness(target='89.39.106.190/31', target_type='NETBLOCK_OWNER') as h:
            h.route(API + r'89\.39\.106\.190$', text='', code=404)
            h.route(API + r'89\.39\.106\.191$', json=fixture_json('sfp_spur/context_vpn_doc_example.json'))

            h.run('NETBLOCK_OWNER', '89.39.106.190/31')

            self.assertEqual(2, len(h.requests))
            self.assertEqual(['89.39.106.191'], h.data('IP_ADDRESS'))
            finding = h.emitted('MALICIOUS_IPADDR')[0]
            self.assertEqual('IP_ADDRESS', finding.sourceEvent.eventType)
            self.assertEqual('89.39.106.191', finding.sourceEvent.data)

    def test_handleEvent_rejected_token_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_spur/unauthenticated.json'), code=401)

            h.run('IP_ADDRESS', '89.39.106.191')
            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.emitted())

    def test_handleEvent_exhausted_quota_sets_errorState(self):
        with self.harness() as h:
            h.route(API, json={'code': 429, 'message': 'quota exceeded'}, code=429)

            h.run('IP_ADDRESS', '89.39.106.191')

            self.assertTrue(h.module.errorState)

    def test_handleEvent_bad_input_and_malformed_json_emit_nothing(self):
        for resp in ({'text': '{"code":400}', 'code': 400}, {'text': 'not json', 'code': 200}, {'text': None, 'code': 500}):
            with self.subTest(resp=resp):
                with self.harness() as h:
                    h.route(API, **resp)
                    h.run('IP_ADDRESS', '89.39.106.191')
                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)
