# Fixtures (sfp_opennic/):
#   geoip_bare.txt - real response of the OpenNIC GeoIP API
#   https://api.opennicproject.org/geoip/?bare&ipv=4&res=20&pct=95, fetched with
#   curl on 2026-11-29 (the module asks for res=5; the format is the same).
#   responses.json - real answers from the OpenNIC Tier 2 servers 195.10.195.195
#   (first in that list) and 134.195.4.2 (ns4.any, first built-in fallback),
#   captured with dnspython dns.query.udp() on 2026-11-29 for opennic.glue and
#   grep.geek (A and AAAA) and a non-existent .geek name (NXDOMAIN).
import unittest

from modules.sfp_opennic import sfp_opennic
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

RESPONSES = fixture_json('sfp_opennic/responses.json')['responses']
SERVER_LIST = fixture_text('sfp_opennic/geoip_bare.txt')
API = r'^https://api\.opennicproject\.org/geoip/\?bare&ipv=4&res=5&pct=95$'


class TestModuleOpenNic(unittest.TestCase):

    def test_opts(self):
        module = sfp_opennic()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_opennic()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_opennic()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_opennic()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_opennic, self.default_options, opts=opts)

    def test_handleEvent_opennic_host_resolves_to_ipv4_and_ipv6_addresses(self):
        with self.harness() as h:
            server = h.dns_server(RESPONSES)
            h.route(API, text=SERVER_LIST)
            events = h.run('INTERNET_NAME', 'opennic.glue')
            self.assertEqual([
                ('IP_ADDRESS', '168.119.153.26'),
                ('IP_ADDRESS', '195.201.99.61'),
                ('IPV6_ADDRESS', '2a01:4f8:c17:fa94::'),
                ('IPV6_ADDRESS', '2a01:4f8:c2c:e789::'),
            ], [(e.eventType, e.data) for e in events])
            self.assertTrue(all(e.sourceEvent.data == 'opennic.glue' for e in events))
            self.assertEqual(1, len(h.requests))
        self.assertEqual([('195.10.195.195', 'opennic.glue', 'A'), ('195.10.195.195', 'opennic.glue', 'AAAA')],
                         server.queries)

    def test_handleEvent_affiliate_host_emits_affiliate_addresses(self):
        with self.harness() as h:
            h.dns_server(RESPONSES)
            h.route(API, text=SERVER_LIST)
            events = h.run('AFFILIATE_INTERNET_NAME', 'grep.geek')
            self.assertEqual([
                ('AFFILIATE_IPADDR', '161.97.219.85'),
                ('AFFILIATE_IPV6_ADDRESS', '2001:470:4212:1::254'),
            ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_unresolved_host_is_resolved_on_opennic(self):
        with self.harness() as h:
            h.dns_server(RESPONSES)
            h.route(API, text=SERVER_LIST)
            h.run('INTERNET_NAME_UNRESOLVED', 'grep.geek')
            self.assertEqual(['161.97.219.85'], h.data('IP_ADDRESS'))
            self.assertEqual(['2001:470:4212:1::254'], h.data('IPV6_ADDRESS'))

    def test_handleEvent_affiliates_skipped_when_disabled(self):
        with self.harness(checkaffiliates=False) as h:
            server = h.dns_server(RESPONSES)
            self.assertEqual([], h.run('AFFILIATE_INTERNET_NAME', 'grep.geek'))
            self.assertEqual([], h.requests)
        self.assertEqual([], server.queries)

    def test_handleEvent_icann_and_retired_tlds_are_not_queried(self):
        with self.harness() as h:
            server = h.dns_server(RESPONSES)
            for host in ['spiderfoot.net', 'example.free', 'example.bit', 'example.lib']:
                self.assertEqual([], h.run('INTERNET_NAME', host))
            self.assertEqual([], h.requests)
        self.assertEqual([], server.queries)

    def test_handleEvent_nxdomain_should_not_return_event(self):
        with self.harness() as h:
            server = h.dns_server(RESPONSES)
            h.route(API, text=SERVER_LIST)
            self.assertEqual([], h.run('INTERNET_NAME', 'nonexistent-sf-test-xyz-123.geek'))
        # No AAAA lookup once the name is known not to exist.
        self.assertEqual([('195.10.195.195', 'nonexistent-sf-test-xyz-123.geek', 'A')], server.queries)

    def test_handleEvent_server_list_failure_falls_back_to_builtin_servers(self):
        with self.harness() as h:
            server = h.dns_server(RESPONSES)
            h.route(API, text='<html>Service Unavailable</html>', code=503)
            events = h.run('INTERNET_NAME', 'opennic.glue')
            self.assertEqual(['168.119.153.26', '195.201.99.61'], h.data('IP_ADDRESS'))
            self.assertEqual(4, len(events))
            self.assertNotIn('opennic_nameservers', h.cache)
        self.assertEqual({'134.195.4.2'}, {q[0] for q in server.queries})

    def test_handleEvent_garbage_server_list_falls_back_to_builtin_servers(self):
        with self.harness() as h:
            server = h.dns_server(RESPONSES)
            h.route(API, text='<html><body>Maintenance</body></html>')
            h.run('INTERNET_NAME', 'opennic.glue')
            self.assertEqual(['168.119.153.26', '195.201.99.61'], h.data('IP_ADDRESS'))
        self.assertEqual('134.195.4.2', server.queries[0][0])

    def test_handleEvent_server_list_is_fetched_once_and_cached(self):
        with self.harness() as h:
            h.dns_server(RESPONSES)
            h.route(API, text=SERVER_LIST)
            h.run('INTERNET_NAME', 'opennic.glue')
            h.run('INTERNET_NAME', 'grep.geek')
            self.assertEqual(1, len(h.requests))
            self.assertEqual(SERVER_LIST.split(), h.cache['opennic_nameservers'].split('\n'))

    def test_handleEvent_cached_server_list_is_used_without_fetching(self):
        with self.harness() as h:
            server = h.dns_server(RESPONSES)
            h.cache['opennic_nameservers'] = '134.195.4.2\n'
            h.run('INTERNET_NAME', 'opennic.glue')
            self.assertEqual([], h.requests)
            self.assertEqual(['168.119.153.26', '195.201.99.61'], h.data('IP_ADDRESS'))
        self.assertEqual({'134.195.4.2'}, {q[0] for q in server.queries})

    def test_handleEvent_unreachable_servers_should_not_return_event(self):
        with self.harness() as h:
            h.dns_server({})
            h.route(API, text=SERVER_LIST)
            self.assertEqual([], h.run('INTERNET_NAME', 'opennic.glue'))
