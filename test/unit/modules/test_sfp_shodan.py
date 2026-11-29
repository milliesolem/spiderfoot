# Fixtures (test/unit/modules/fixtures/sfp_shodan/):
#   host_1.1.1.1.json    real reply of https://api.shodan.io/shodan/host/1.1.1.1 captured 2026-11-29,
#                        trimmed to four services (53/tcp, 53/udp, 161/udp, 443/tcp), the HTTP banner cut
#                        after its headers and hostnames reduced to Cloudflare's own
#   not_found.json       real HTTP 404 body of https://api.shodan.io/shodan/host/192.0.2.1, 2026-11-29
#   search_hostname.json /shodan/host/search reply in the documented shape ({matches, facets, total},
#                        https://developer.shodan.io/api), built from one of the 1.1.1.1 banners
#   search_denied.json   error body Shodan sends when a key may not run filtered searches
import unittest
from unittest import mock

from modules.sfp_shodan import sfp_shodan
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

HOST = r'^https://api\.shodan\.io/shodan/host/'
SEARCH = r'^https://api\.shodan\.io/shodan/host/search\?'


class TestModuleShodan(unittest.TestCase):

    def test_opts(self):
        module = sfp_shodan()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_shodan()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_shodan()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_shodan()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_shodan()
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

    def setUp(self):
        patcher = mock.patch('modules.sfp_shodan.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, target='1.1.1.1', target_type='IP_ADDRESS', **opts):
        return ModuleHarness(sfp_shodan, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', **opts},
                             target_value=target, target_type=target_type)

    def test_handleEvent_ip_emits_ports_banners_software_and_asn(self):
        with self.harness() as h:
            h.route(HOST + r'1\.1\.1\.1\?key=k$', json=fixture_json('sfp_shodan/host_1.1.1.1.json'))

            h.run('IP_ADDRESS', '1.1.1.1')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['Brisbane, Australia'], h.data('GEOINFO'))
            self.assertEqual(['1.1.1.1:53', '1.1.1.1:161', '1.1.1.1:443'], h.data('TCP_PORT_OPEN'))
            banners = h.data('TCP_PORT_OPEN_BANNER')
            self.assertEqual(4, len(banners))
            self.assertEqual('Recursion: enabled\nResolver ID: sjc05', banners[0])
            self.assertEqual('Recursion: enabled\nResolver ID: cgk02', banners[1])
            self.assertTrue(banners[2].startswith('SNMP:\n  Versions:'))
            self.assertTrue(banners[3].startswith('HTTP/1.1 403 Forbidden\r\nServer: cloudflare'))
            self.assertEqual(['ciscoSystems', 'CloudFlare'], h.data('SOFTWARE_USED'))
            self.assertEqual(['13335'], h.data('BGP_AS_MEMBER'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))
            self.assertEqual({'RAW_RIR_DATA', 'GEOINFO', 'TCP_PORT_OPEN', 'TCP_PORT_OPEN_BANNER',
                              'SOFTWARE_USED', 'BGP_AS_MEMBER'}, h.types())
            for e in h.emitted():
                self.assertEqual('1.1.1.1', e.sourceEvent.data)

    def test_handleEvent_ip_reports_os_device_and_vulns(self):
        host = fixture_json('sfp_shodan/host_1.1.1.1.json')
        host['os'] = 'Linux'
        host['data'][3]['devtype'] = 'firewall'
        host['devtype'] = 'firewall'
        host['data'][3]['vulns'] = {'CVE-2014-0160': {'verified': True, 'cvss': 5.0, 'summary': 'Heartbleed', 'references': []}}
        with self.harness() as h:
            h.route(HOST, json=host)
            h.sf.cveInfo = lambda cve: ('VULNERABILITY_CVE_MEDIUM', f'{cve}\nScore: 5.0')

            h.run('IP_ADDRESS', '1.1.1.1')

            self.assertEqual(['Linux (1.1.1.1)'], h.data('OPERATING_SYSTEM'))
            self.assertEqual(['firewall (1.1.1.1)'], h.data('DEVICE_TYPE'))
            self.assertEqual(['CVE-2014-0160\nScore: 5.0'], h.data('VULNERABILITY_CVE_MEDIUM'))

    def test_handleEvent_netblock_creates_ip_events_as_parents(self):
        with self.harness(target='1.1.1.0/31', target_type='NETBLOCK_OWNER') as h:
            h.route(HOST + r'1\.1\.1\.0\?', text=fixture_text('sfp_shodan/not_found.json'), code=404)
            h.route(HOST + r'1\.1\.1\.1\?', json=fixture_json('sfp_shodan/host_1.1.1.1.json'))

            h.run('NETBLOCK_OWNER', '1.1.1.0/31')

            self.assertEqual(2, len(h.requests))
            self.assertEqual(['1.1.1.1'], h.data('IP_ADDRESS'))
            ports = h.emitted('TCP_PORT_OPEN')
            self.assertEqual(3, len(ports))
            self.assertEqual('IP_ADDRESS', ports[0].sourceEvent.eventType)

    def test_handleEvent_netblock_stops_after_rejected_key(self):
        with self.harness(target='1.1.1.0/30', target_type='NETBLOCK_OWNER') as h:
            h.route(HOST, text='<html><title>401 Unauthorized</title></html>', code=401)

            h.run('NETBLOCK_OWNER', '1.1.1.0/30')

            self.assertTrue(h.module.errorState)
            # The other three addresses are not queried with a dead key.
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.emitted())

    def test_handleEvent_integer_asn_is_reported(self):
        host = fixture_json('sfp_shodan/host_1.1.1.1.json')
        for service in host['data']:
            service['asn'] = 13335
        with self.harness() as h:
            h.route(HOST, json=host)

            h.run('IP_ADDRESS', '1.1.1.1')

            self.assertEqual(['13335'], h.data('BGP_AS_MEMBER'))

    def test_handleEvent_not_found_emits_nothing(self):
        with self.harness() as h:
            h.route(HOST, text=fixture_text('sfp_shodan/not_found.json'), code=404)

            h.run('IP_ADDRESS', '192.0.2.1')

            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(HOST, text='<html>Just a moment...</html>', code=200)

            h.run('IP_ADDRESS', '1.1.1.1')

            self.assertEqual([], h.emitted())

    def test_handleEvent_rejected_key_sets_errorState(self):
        with self.harness() as h:
            h.route(HOST, text='<html><title>401 Unauthorized</title></html>', code=401)

            h.run('IP_ADDRESS', '1.1.1.1')
            h.run('IP_ADDRESS', '1.0.0.1')

            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_domain_search_emits_raw_data(self):
        with self.harness(target='one.one', target_type='INTERNET_NAME') as h:
            h.route(SEARCH + r'query=hostname%3Aone\.one&key=k$', json=fixture_json('sfp_shodan/search_hostname.json'))

            h.run('DOMAIN_NAME', 'one.one')

            # Only the search runs: /shodan/host/ takes IP addresses, not domains.
            self.assertEqual([], h.unmatched)
            self.assertEqual(1, len(h.requests))
            self.assertEqual({'RAW_RIR_DATA'}, h.types())
            self.assertIn("'total': 1", h.data('RAW_RIR_DATA')[0])

    def test_handleEvent_denied_search_keeps_host_lookups_working(self):
        with self.harness(target='one.one', target_type='INTERNET_NAME') as h:
            h.route(SEARCH, text=fixture_text('sfp_shodan/search_denied.json'), code=403)
            h.route(HOST, json=fixture_json('sfp_shodan/host_1.1.1.1.json'))

            h.run('DOMAIN_NAME', 'one.one')
            h.run('WEB_ANALYTICS_ID', 'Google Analytics: UA-1234567-1')
            h.run('IP_ADDRESS', '1.1.1.1')

            self.assertFalse(h.module.errorState)
            self.assertTrue(h.module.searchDenied)
            # The second search is not attempted once one was denied.
            self.assertEqual(1, len([u for u in h.urls() if '/search?' in u]))
            self.assertEqual(3, len(h.data('TCP_PORT_OPEN')))

    def test_handleEvent_web_analytics_id_searches_html(self):
        with self.harness(target='one.one', target_type='INTERNET_NAME') as h:
            h.route(SEARCH, json=fixture_json('sfp_shodan/search_hostname.json'))

            h.run('WEB_ANALYTICS_ID', 'Google Analytics: UA-1234567-1')
            h.run('WEB_ANALYTICS_ID', 'Quantcast: p-abc')

            self.assertEqual(1, len(h.requests))
            self.assertIn('query=http.html%3A%22UA-1234567-1%22', h.urls()[0])
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))
