# Fixtures (sfp_voipbl/):
#   update.txt - lines of https://voipbl.org/update as served on 2026-11-29
#   (HTTP 200, "# TOTAL NETBLOCK: 122300" header, one IPv4 CIDR per line; the
#   live list was last updated 2026-11-28 per https://voipbl.org/getinfo),
#   trimmed to the header, the first entries, some /24 and /30 blocks and the
#   last entries.
import unittest

from modules.sfp_voipbl import sfp_voipbl
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

UPDATE = fixture_text('sfp_voipbl/update.txt')
OPTS = {'_fetchtimeout': 5, '_useragent': 'SpiderFoot'}


class TestModuleVoipbl(unittest.TestCase):

    def test_opts(self):
        module = sfp_voipbl()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_voipbl()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_voipbl()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_voipbl()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, opts=None, **route):
        h = ModuleHarness(sfp_voipbl, self.default_options, opts={**OPTS, **(opts or {})})
        h.route(r'^https://voipbl\.org/update$', **(route or {'text': UPDATE}))
        return h

    def test_parseBlacklist_merges_ranges(self):
        module = sfp_voipbl()
        starts, ends = module.parseBlacklist("# TOTAL NETBLOCK: 3\n10.0.0.0/31\n10.0.0.2/32\n10.0.1.0/24\nnot-a-cidr\n\n")
        self.assertEqual([167772160, 167772416], starts)
        self.assertEqual([167772162, 167772671], ends)

    def test_handleEvent_listed_ip(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '223.252.34.60')
        text = "VoIP Blacklist (VoIPBL) [223.252.34.60]\n<SFURL>https://voipbl.org/check/?ip=223.252.34.60</SFURL>"
        self.assertEqual([
            ('MALICIOUS_IPADDR', text),
            ('BLACKLISTED_IPADDR', text),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_ip_inside_listed_block(self):
        with self.harness() as h:
            events = h.run('AFFILIATE_IPADDR', '103.11.190.77')
        self.assertEqual(['MALICIOUS_AFFILIATE_IPADDR', 'BLACKLISTED_AFFILIATE_IPADDR'], [e.eventType for e in events])

    def test_handleEvent_netblock_overlapping_listed_block(self):
        with self.harness() as h:
            events = h.run('NETBLOCK_OWNER', '2.57.90.0/24')
            events += h.run('NETBLOCK_MEMBER', '45.83.34.128/25')
        self.assertEqual(['MALICIOUS_NETBLOCK', 'BLACKLISTED_NETBLOCK', 'MALICIOUS_SUBNET', 'BLACKLISTED_SUBNET'],
                         [e.eventType for e in events])
        self.assertEqual('VoIP Blacklist (VoIPBL) [2.57.90.0/24]', events[0].data.split('\n')[0])

    def test_handleEvent_not_listed_emits_nothing(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '192.0.2.1')
            events += h.run('NETBLOCK_OWNER', '2.57.91.0/24')
            events += h.run('IP_ADDRESS', '2.57.90.3')
        self.assertEqual([], events)

    def test_handleEvent_list_is_fetched_and_parsed_once(self):
        with self.harness() as h:
            h.run('IP_ADDRESS', '192.0.2.1')
            h.run('IP_ADDRESS', '223.252.34.60')
            h.run('NETBLOCK_OWNER', '2.57.90.0/24')
            self.assertEqual(1, len(h.requests))
            self.assertEqual(UPDATE, h.cache['voipbl'])

    def test_handleEvent_cached_list_is_used(self):
        with self.harness() as h:
            h.cache['voipbl'] = "103.24.201.0/24\n"
            events = h.run('IP_ADDRESS', '103.24.201.9')
        self.assertEqual(['MALICIOUS_IPADDR', 'BLACKLISTED_IPADDR'], [e.eventType for e in events])
        self.assertEqual([], h.requests)

    def test_handleEvent_http_error_sets_errorState(self):
        with self.harness(text='', code=503) as h:
            events = h.run('IP_ADDRESS', '223.252.34.60')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_empty_list_emits_nothing(self):
        with self.harness(text='# TOTAL NETBLOCK: 0\n') as h:
            events = h.run('IP_ADDRESS', '223.252.34.60')
        self.assertEqual([], events)
        self.assertFalse(h.module.errorState)

    def test_handleEvent_unexpected_page_is_not_cached_and_sets_errorState(self):
        with self.harness(text='<html><body>Service temporarily unavailable</body></html>') as h:
            events = h.run('IP_ADDRESS', '223.252.34.60')
            h.run('IP_ADDRESS', '103.24.201.9')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertNotIn('voipbl', h.cache)
        self.assertEqual(1, len(h.requests))
