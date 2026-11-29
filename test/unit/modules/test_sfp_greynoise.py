# Fixtures (test/unit/modules/fixtures/sfp_greynoise/), prepared 2026-11-29 (no GreyNoise key was available):
#   ip_v3_docs_example.json  GET /v3/ip/{ip} response assembled from the field examples of the IPResponseV3
#                            schema in https://docs.greynoise.io/reference/v3ip (benign, actor Shodan.io)
#   ip_v3_malicious.json     the same document turned into a malicious Tor exit seen 2026-11-28
#   gnql_v3_netblock.json    GET /v3/gnql response built from the GNQLV3Response schema examples of
#                            https://docs.greynoise.io/reference/gnqlv3query, with one malicious and one benign IP
#   error_unauthorized.json  real HTTP 401 body from api.greynoise.io/v3/ip/8.8.8.8 with a bad key
import unittest
from datetime import datetime, timezone
from unittest import mock

from modules.sfp_greynoise import sfp_greynoise
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

IP = r'^https://api\.greynoise\.io/v3/ip/'
GNQL = r'^https://api\.greynoise\.io/v3/gnql\?'
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc).timestamp()


class TestModuleGreynoise(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch('modules.sfp_greynoise.time.time', return_value=NOW)
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_greynoise, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', **opts},
                             target_value='185.220.101.1', target_type='IP_ADDRESS')

    def test_opts(self):
        module = sfp_greynoise()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_greynoise()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_greynoise()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_greynoise()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_greynoise()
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
            self.assertEqual([], h.run('IP_ADDRESS', '185.220.101.1'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_malicious_ip_lookup(self):
        with self.harness() as h:
            h.route(IP + r'185\.220\.101\.1$', json=fixture_json('sfp_greynoise/ip_v3_malicious.json'))
            events = h.run('IP_ADDRESS', '185.220.101.1')

            self.assertEqual(['GEOINFO', 'BGP_AS_MEMBER', 'COMPANY_NAME', 'OPERATING_SYSTEM', 'RAW_RIR_DATA', 'MALICIOUS_IPADDR'],
                             [e.eventType for e in events])
            self.assertEqual(['Frankfurt am Main, Germany'], h.data('GEOINFO'))
            self.assertEqual(['208294'], h.data('BGP_AS_MEMBER'))
            self.assertEqual(['CIA TRIAD SECURITY LLC'], h.data('COMPANY_NAME'))
            self.assertEqual(['Linux 2.2-3.x'], h.data('OPERATING_SYSTEM'))
            self.assertEqual([
                "GreyNoise - Mass-Scanning IP Detected [185.220.101.1]\n"
                " - Classification: malicious\n"
                " - Scans For Tags: Mirai\n"
                " - Scans For CVEs: CVE-2020-1234, CVE-2021-2345\n"
                "<SFURL>https://viz.greynoise.io/ip/185.220.101.1</SFURL>"
            ], h.data('MALICIOUS_IPADDR'))
            self.assertIn('"internet_scanner_intelligence"', h.data('RAW_RIR_DATA')[0])
            self.assertEqual('k', h.requests[0]['headers']['key'])

    def test_benign_scanner_is_not_reported_as_malicious(self):
        with self.harness(age_limit_days=0) as h:
            h.route(IP + r'8\.8\.8\.8$', json=fixture_json('sfp_greynoise/ip_v3_docs_example.json'))
            h.run('IP_ADDRESS', '8.8.8.8')
            self.assertEqual(['GEOINFO', 'BGP_AS_MEMBER', 'COMPANY_NAME', 'OPERATING_SYSTEM', 'RAW_RIR_DATA'],
                             [e.eventType for e in h.events])
            self.assertEqual(['Seattle, United States'], h.data('GEOINFO'))
            self.assertEqual(['521'], h.data('BGP_AS_MEMBER'))
            self.assertEqual(['DigitalOcean, LLC'], h.data('COMPANY_NAME'))

    def test_old_records_are_skipped(self):
        with self.harness() as h:
            h.route(IP, json=fixture_json('sfp_greynoise/ip_v3_docs_example.json'))
            # last_seen 2018-02-28 is outside age_limit_days=30.
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))

    def test_affiliate_gets_threat_event_but_no_metadata(self):
        with self.harness() as h:
            h.route(IP, json=fixture_json('sfp_greynoise/ip_v3_malicious.json'))
            events = h.run('AFFILIATE_IPADDR', '185.220.101.1')
            self.assertEqual(['MALICIOUS_AFFILIATE_IPADDR'], [e.eventType for e in events])

    def test_ip_not_seen_by_greynoise(self):
        not_seen = {'ip': '192.0.2.1', 'internet_scanner_intelligence': {'found': False},
                    'business_service_intelligence': {'found': False}}
        with self.harness() as h:
            h.route(IP, json=not_seen)
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.1'))
            self.assertFalse(h.module.errorState)
        with self.harness() as h:
            h.route(IP, json={'message': 'not found'}, code=404)
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.1'))
            self.assertFalse(h.module.errorState)

    def test_netblock_owner_uses_gnql(self):
        with self.harness() as h:
            h.route(GNQL, json=fixture_json('sfp_greynoise/gnql_v3_netblock.json'))
            h.run('NETBLOCK_OWNER', '71.6.135.128/30')

            self.assertIn('query=ip%3A71.6.135.128%2F30', h.requests[0]['url'])
            # The benign record from the docs example was last seen in 2018, so only one IP is reported.
            self.assertEqual(['IP_ADDRESS', 'MALICIOUS_IPADDR'], [e.eventType for e in h.events])
            ip_evt, mal_evt = h.events
            self.assertEqual('71.6.135.130', ip_evt.data)
            self.assertIs(ip_evt, mal_evt.sourceEvent)
            self.assertEqual(
                "GreyNoise - Mass-Scanning IP Detected [71.6.135.130]\n"
                " - Classification: malicious\n"
                " - Scans For Tags: Mirai\n"
                " - Scans For CVEs: CVE-2020-1234, CVE-2021-2345\n"
                "<SFURL>https://viz.greynoise.io/ip/71.6.135.130</SFURL>",
                mal_evt.data)

    def test_netblock_benign_scanners_get_no_ip_event(self):
        data = fixture_json('sfp_greynoise/gnql_v3_netblock.json')
        for rec in data['data']:
            rec['internet_scanner_intelligence']['last_seen'] = '2026-11-28'
        with self.harness() as h:
            h.route(GNQL, json=data)
            h.run('NETBLOCK_MEMBER', '71.6.135.128/30')
            # 71.6.135.131 is a recent benign scanner: no AFFILIATE_IPADDR for it.
            self.assertEqual(['71.6.135.130'], h.data('AFFILIATE_IPADDR'))
            self.assertEqual(1, len(h.data('MALICIOUS_AFFILIATE_IPADDR')))

    def test_netblock_ip_event_is_not_looked_up_again(self):
        # Modules receive their own events, so the IP_ADDRESS emitted for a netblock
        # hit comes straight back; it must not cost a second lookup or a duplicate.
        with self.harness() as h:
            h.route(GNQL, json=fixture_json('sfp_greynoise/gnql_v3_netblock.json'))
            h.route(IP, json=fixture_json('sfp_greynoise/ip_v3_malicious.json'))
            h.run('NETBLOCK_OWNER', '71.6.135.128/30')
            ip_evt = h.emitted('IP_ADDRESS')[0]
            self.assertEqual([], h.run('IP_ADDRESS', ip_evt.data, source=ip_evt.sourceEvent))
            self.assertEqual(1, len(h.requests))
            self.assertEqual(1, len(h.data('MALICIOUS_IPADDR')))

    def test_netblock_member_reports_affiliates(self):
        with self.harness() as h:
            h.route(GNQL, json=fixture_json('sfp_greynoise/gnql_v3_netblock.json'))
            h.run('NETBLOCK_MEMBER', '71.6.135.128/30')
            self.assertEqual(['AFFILIATE_IPADDR', 'MALICIOUS_AFFILIATE_IPADDR'], [e.eventType for e in h.events])

    def test_netblock_too_large_is_skipped(self):
        with self.harness() as h:
            self.assertEqual([], h.run('NETBLOCK_OWNER', '71.6.0.0/16'))
            self.assertEqual([], h.requests)

    def test_rejected_key_sets_errorState(self):
        with self.harness() as h:
            h.route(IP, text=fixture_text('sfp_greynoise/error_unauthorized.json'), code=401)
            self.assertEqual([], h.run('IP_ADDRESS', '185.220.101.1'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '185.220.101.2'))
            self.assertEqual(1, len(h.requests))

    def test_rate_limit_sets_errorState(self):
        with self.harness() as h:
            h.route(IP, json={'message': 'rate limit exceeded'}, code=429)
            h.run('IP_ADDRESS', '185.220.101.1')
            self.assertTrue(h.module.errorState)

    def test_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(IP, text='<html>bad gateway</html>')
            self.assertEqual([], h.run('IP_ADDRESS', '185.220.101.1'))
            self.assertFalse(h.module.errorState)
