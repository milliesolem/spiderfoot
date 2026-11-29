# Fixtures (sfp_uceprotect/):
#   dns.json - sf.resolveHost() answers from the system resolver on 2026-11-29:
#   the 127.0.0.2 test record answers 127.0.0.2 on dnsbl-1 and dnsbl-2 (TXT
#   "Test Record. UCEPROTECT.NET LEVEL 1 List is active."), 127.0.0.1 is not
#   listed on either level.
import unittest

from modules.sfp_uceprotect import sfp_uceprotect
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

ANSWERS = fixture_json('sfp_uceprotect/dns.json')['captured']
URL = '<SFURL>https://www.uceprotect.net/en/rblcheck.php?ipr={}</SFURL>'


class TestModuleUceprotect(unittest.TestCase):

    def test_opts(self):
        module = sfp_uceprotect()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_uceprotect()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_uceprotect()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_uceprotect()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, answers=ANSWERS, opts=None):
        h = ModuleHarness(sfp_uceprotect, self.default_options, opts=opts)
        for name, answer in answers.items():
            h.dns_answer('A', name, answer)
        return h

    def test_handleEvent_level1_is_malicious_level2_is_blacklisted_only(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '127.0.0.2')
        level1 = f"UCEPROTECT - Level 1 (high likelihood) [127.0.0.2]\n{URL.format('127.0.0.2')}"
        level2 = f"UCEPROTECT - Level 2 (some false positives) [127.0.0.2]\n{URL.format('127.0.0.2')}"
        self.assertEqual([
            ('BLACKLISTED_IPADDR', level1),
            ('MALICIOUS_IPADDR', level1),
            ('BLACKLISTED_IPADDR', level2),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_level2_only_neighbour(self):
        answers = {'5.2.0.192.dnsbl-2.uceprotect.net': ['5.2.0.192.dnsbl-2.uceprotect.net', '127.0.0.2']}
        with self.harness(answers) as h:
            events = h.run('AFFILIATE_IPADDR', '192.0.2.5')
        self.assertEqual([
            ('BLACKLISTED_AFFILIATE_IPADDR', f"UCEPROTECT - Level 2 (some false positives) [192.0.2.5]\n{URL.format('192.0.2.5')}"),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_not_listed_emits_nothing(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '127.0.0.1')
        self.assertEqual([], events)

    def test_handleEvent_nxdomain_rewriting_resolver_is_not_a_listing(self):
        # Resolvers that rewrite NXDOMAIN answer with a search/ad page address.
        answers = {
            '6.2.0.192.dnsbl-1.uceprotect.net': ['6.2.0.192.dnsbl-1.uceprotect.net', '198.51.100.80'],
            '6.2.0.192.dnsbl-2.uceprotect.net': ['198.51.100.80'],
        }
        with self.harness(answers) as h:
            events = h.run('IP_ADDRESS', '192.0.2.6')
        self.assertEqual([], events)

    def test_handleEvent_subnet_reports_listed_member(self):
        with self.harness() as h:
            events = h.run('NETBLOCK_MEMBER', '127.0.0.0/30')
        self.assertEqual(['BLACKLISTED_SUBNET', 'MALICIOUS_SUBNET', 'BLACKLISTED_SUBNET'], [e.eventType for e in events])

    def test_handleEvent_subnet_larger_than_maxsubnet_is_skipped(self):
        with self.harness(opts={'maxsubnet': 31}) as h:
            events = h.run('NETBLOCK_MEMBER', '127.0.0.0/30')
        self.assertEqual([], events)
