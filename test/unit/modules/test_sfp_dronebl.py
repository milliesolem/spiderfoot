# Fixtures (sfp_dronebl/):
#   dns.json - "captured": sf.resolveHost() answers from the system resolver on
#   2026-11-29 (the 127.0.0.2 test point answers 127.0.0.1, the "Testing class",
#   and 127.0.0.1 is not listed). "documented": the same answer shape with
#   listing codes taken from the class table at https://dronebl.org/classes.
import unittest

from modules.sfp_dronebl import sfp_dronebl
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

DNS = fixture_json('sfp_dronebl/dns.json')
ANSWERS = {**DNS['captured'], **DNS['documented']}


class TestModuleDronebl(unittest.TestCase):

    def test_opts(self):
        module = sfp_dronebl()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_dronebl()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_dronebl()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_dronebl()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, opts=None):
        h = ModuleHarness(sfp_dronebl, self.default_options, opts=opts)
        for name, answers in ANSWERS.items():
            h.dns_answer('A', name, answers)
        return h

    def test_handleEvent_http_proxy_is_blacklisted_and_proxy_host(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '192.0.2.9')
        self.assertEqual([
            ('BLACKLISTED_IPADDR', 'dronebl.org - HTTP Proxy [192.0.2.9]'),
            ('PROXY_HOST', '192.0.2.9'),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_abused_vpn_is_malicious_and_vpn_host(self):
        with self.harness() as h:
            events = h.run('AFFILIATE_IPADDR', '192.0.2.19')
        self.assertEqual([
            ('BLACKLISTED_AFFILIATE_IPADDR', 'dronebl.org - Abused VPN Service [192.0.2.19]'),
            ('MALICIOUS_AFFILIATE_IPADDR', 'dronebl.org - Abused VPN Service [192.0.2.19]'),
            ('VPN_HOST', '192.0.2.19'),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_irc_drone_is_malicious(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '192.0.2.3')
        self.assertEqual([
            ('BLACKLISTED_IPADDR', 'dronebl.org - IRC Drone [192.0.2.3]'),
            ('MALICIOUS_IPADDR', 'dronebl.org - IRC Drone [192.0.2.3]'),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_sample_data_class_is_blacklisted_only(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '192.0.2.2')
        self.assertEqual([
            ('BLACKLISTED_IPADDR', 'dronebl.org - Sample data used for heuristical analysis [192.0.2.2]'),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_testing_class_from_test_point_emits_nothing_and_no_error(self):
        with self.harness() as h:
            errors = []
            h.module.error = errors.append
            events = h.run('IP_ADDRESS', '127.0.0.2')
        self.assertEqual([], events)
        self.assertEqual([], errors)

    def test_handleEvent_unknown_return_code_is_reported_not_emitted(self):
        with self.harness() as h:
            errors = []
            h.module.error = errors.append
            events = h.run('IP_ADDRESS', '192.0.2.77')
        self.assertEqual([], events)
        self.assertEqual(1, len(errors))
        self.assertIn('127.0.0.77', errors[0])

    def test_handleEvent_not_listed_emits_nothing(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '127.0.0.1')
        self.assertEqual([], events)

    def test_handleEvent_netblock_checks_each_address(self):
        with self.harness() as h:
            h.dns_answer('A', '8.2.0.192.dnsbl.dronebl.org', ['127.0.0.8'])
            events = h.run('NETBLOCK_OWNER', '192.0.2.8/30')
        self.assertEqual([
            ('BLACKLISTED_NETBLOCK', 'dronebl.org - SOCKS Proxy [192.0.2.8]'),
            ('PROXY_HOST', '192.0.2.8'),
            ('BLACKLISTED_NETBLOCK', 'dronebl.org - HTTP Proxy [192.0.2.9]'),
            ('PROXY_HOST', '192.0.2.9'),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_netblock_larger_than_maxnetblock_is_skipped(self):
        with self.harness(opts={'maxnetblock': 30}) as h:
            events = h.run('NETBLOCK_OWNER', '192.0.2.0/24')
        self.assertEqual([], events)

    def test_handleEvent_netblock_lookup_disabled(self):
        with self.harness(opts={'netblocklookup': False}) as h:
            events = h.run('NETBLOCK_OWNER', '192.0.2.8/30')
        self.assertEqual([], events)
