# Fixture (test/unit/modules/fixtures/sfp_dnsneighbor/), captured 2026-11-29
# with dnspython against the system resolver:
#   1.1.1.0-28.json - PTR answers for 1.1.1.0-1.1.1.15 (only .1, .2 and .3 have
#                     one) and A/AAAA answers for the names they point to
import unittest

from modules.sfp_dnsneighbor import sfp_dnsneighbor
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json


def load_dns(h):
    for kind, answers in fixture_json('sfp_dnsneighbor/1.1.1.0-28.json').items():
        for host, addrs in answers.items():
            h.dns_answer(kind, host, addrs)


class TestModuleDnsNeighbor(unittest.TestCase):

    def test_opts(self):
        module = sfp_dnsneighbor()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_dnsneighbor()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_dnsneighbor()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_dnsneighbor()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target='1.1.1.1', target_type='IP_ADDRESS', **opts):
        h = ModuleHarness(sfp_dnsneighbor, self.default_options, opts=opts,
                          target_value=target, target_type=target_type)
        load_dns(h)
        self.lookups = []
        resolve = h.sf.resolveIP

        def tracking_resolveIP(ip):
            self.lookups.append(ip)
            return resolve(ip)

        h.sf.resolveIP = tracking_resolveIP
        return h

    def test_handleEvent_neighbours_of_ip_target_are_affiliates(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '1.1.1.1')
            self.assertEqual([('AFFILIATE_IPADDR', '1.1.1.2'), ('AFFILIATE_IPADDR', '1.1.1.3')],
                             [(e.eventType, e.data) for e in events])
            self.assertTrue(all(e.sourceEvent.data == '1.1.1.1' for e in events))
            # 1.1.1.0/28 minus the address itself
            self.assertEqual([f'1.1.1.{i}' for i in range(16) if i != 1], self.lookups)

    def test_handleEvent_neighbours_named_under_target_domain(self):
        with self.harness(target='cloudflare-dns.com', target_type='INTERNET_NAME') as h:
            h.run('IP_ADDRESS', '1.1.1.1')
            self.assertEqual(['1.1.1.2', '1.1.1.3'], h.data('IP_ADDRESS'))
            self.assertEqual([], h.data('AFFILIATE_IPADDR'))

    def test_handleEvent_reported_neighbour_does_not_start_a_new_sweep(self):
        with self.harness(target='cloudflare-dns.com', target_type='INTERNET_NAME') as h:
            events = h.run('IP_ADDRESS', '1.1.1.1')
            n = len(self.lookups)
            # The scanner hands the module's own IP_ADDRESS events back to it.
            for e in events:
                h.module.handleEvent(e)
            self.assertEqual(n, len(self.lookups))
            self.assertEqual(2, len(h.emitted()))

    def test_handleEvent_lookasidebits(self):
        with self.harness(lookasidebits=2) as h:
            h.run('IP_ADDRESS', '1.1.1.1')
            self.assertEqual(['1.1.1.0', '1.1.1.2', '1.1.1.3'], self.lookups)
            self.assertEqual(['1.1.1.2', '1.1.1.3'], h.data('AFFILIATE_IPADDR'))

    def test_handleEvent_no_ptr_records(self):
        with self.harness(target='8.8.8.8') as h:
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertEqual(15, len(self.lookups))

    def test_handleEvent_invalid_ip(self):
        with self.harness() as h:
            self.assertEqual([], h.run('IP_ADDRESS', 'not-an-ip'))
            self.assertEqual([], self.lookups)
