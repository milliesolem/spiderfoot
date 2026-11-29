# Fixtures (test/unit/modules/fixtures/sfp_torexits/):
#   details_exit.json  real GET https://onionoo.torproject.org/details?search=flag:exit&fields=or_addresses,exit_addresses,
#                      2026-11-29, trimmed to four relays (dual-stack, exit address differing from its OR address,
#                      OR address only, single-stack) plus the bridges block, which the module must ignore
import unittest

from modules.sfp_torexits import sfp_torexits
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

EXITS = r'^https://onionoo\.torproject\.org/details\?search=flag:exit&fields=or_addresses,exit_addresses$'


class TestModuleTorexits(unittest.TestCase):

    def test_opts(self):
        module = sfp_torexits()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_torexits()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_torexits()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_torexits()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        h = ModuleHarness(sfp_torexits, self.default_options, opts={**self.default_options, **opts},
                          target_value='spiderfoot.net', target_type='INTERNET_NAME')
        h.route(EXITS, text=fixture_text('sfp_torexits/details_exit.json'))
        return h

    def test_parseExitNodes(self):
        with self.harness() as h:
            ips = h.module.parseExitNodes(fixture_text('sfp_torexits/details_exit.json'))

            self.assertEqual({'204.8.96.141', '2620:7:6003::141', '185.191.239.172', '23.151.8.10',
                              '78.142.18.219', '204.137.14.106'}, ips)

    def test_handleEvent_exit_ip(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '23.151.8.10')

            self.assertEqual([('TOR_EXIT_NODE', '23.151.8.10')], [(e.eventType, e.data) for e in events])
            self.assertEqual('23.151.8.10', events[0].sourceEvent.data)

    def test_handleEvent_exit_ipv6_in_expanded_notation(self):
        with self.harness() as h:
            events = h.run('IPV6_ADDRESS', '2620:0007:6003:0000:0000:0000:0000:0141')

            self.assertEqual([('TOR_EXIT_NODE', '2620:0007:6003:0000:0000:0000:0000:0141')],
                             [(e.eventType, e.data) for e in events])

    def test_handleEvent_affiliates(self):
        with self.harness() as h:
            h.run('AFFILIATE_IPADDR', '78.142.18.219')
            h.run('AFFILIATE_IPV6_ADDRESS', '2620:7:6003::141')

            self.assertEqual(['78.142.18.219', '2620:7:6003::141'], h.data('TOR_EXIT_NODE'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_netblock_creates_ip_event_as_parent(self):
        with self.harness() as h:
            events = h.run('NETBLOCK_OWNER', '204.8.96.0/24')

            self.assertEqual([('IP_ADDRESS', '204.8.96.141'), ('TOR_EXIT_NODE', '204.8.96.141')],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual('204.8.96.0/24', events[0].sourceEvent.data)
            self.assertIs(events[0], events[1].sourceEvent)
            # already reported through the netblock
            self.assertEqual([], h.run('IP_ADDRESS', '204.8.96.141'))

    def test_handleEvent_large_ipv6_netblock_does_not_walk_every_address(self):
        with self.harness() as h:
            events = h.run('NETBLOCKV6_OWNER', '2620:7:6003::/48')

            self.assertEqual([('IPV6_ADDRESS', '2620:7:6003::141'), ('TOR_EXIT_NODE', '2620:7:6003::141')],
                             [(e.eventType, e.data) for e in events])
            self.assertIs(events[0], events[1].sourceEvent)

    def test_handleEvent_non_exits_and_bridges_emit_nothing(self):
        with self.harness() as h:
            for etype, data in [('IP_ADDRESS', '8.8.8.8'), ('IP_ADDRESS', '10.176.93.200'),
                                ('IPV6_ADDRESS', 'fd9f:2e19:3bcf::55:a206'), ('NETBLOCK_OWNER', '8.8.8.0/24'),
                                ('NETBLOCKV6_OWNER', '2001:db8::/32')]:
                self.assertEqual([], h.run(etype, data))
            self.assertFalse(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_fetch_failure_sets_errorState(self):
        for code, body in [(503, 'error'), (200, None), (200, ''), (200, 'not json'), (200, '{"relays": []}')]:
            with self.subTest(code=code, body=body), ModuleHarness(sfp_torexits, self.default_options,
                                                                   opts=self.default_options) as h:
                h.route(EXITS, text=body, code=code)

                self.assertEqual([], h.run('IP_ADDRESS', '23.151.8.10'))
                self.assertTrue(h.module.errorState)
                self.assertEqual([], h.run('IP_ADDRESS', '204.8.96.141'))
                self.assertEqual(1, len(h.requests))
                self.assertNotIn('torexitnodes', h.cache)

    def test_handleEvent_disabled_checks_make_no_requests(self):
        with self.harness(checkaffiliates=False, checknetblocks=False) as h:
            for etype, data in [('AFFILIATE_IPADDR', '23.151.8.10'), ('AFFILIATE_IPV6_ADDRESS', '2620:7:6003::141'),
                                ('NETBLOCK_OWNER', '204.8.96.0/24'), ('NETBLOCKV6_OWNER', '2620:7:6003::/48')]:
                self.assertEqual([], h.run(etype, data))
            self.assertEqual([], h.requests)

    def test_handleEvent_uses_cached_list(self):
        with self.harness() as h:
            h.cache['torexitnodes'] = '{"relays": [{"or_addresses": ["192.0.2.10:9001"]}]}'
            self.assertEqual(['192.0.2.10'], [e.data for e in h.run('IP_ADDRESS', '192.0.2.10')])
            self.assertEqual([], h.requests)
