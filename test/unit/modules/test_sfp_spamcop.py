# Fixtures (sfp_spamcop/):
#   dns.json - sf.resolveHost() answers from the system resolver on 2026-11-29:
#   the 127.0.0.2 test point answers 127.0.0.2 (plus the queried name, as
#   gethostbyname_ex reports it) and 127.0.0.1 is not listed.
import unittest

from modules.sfp_spamcop import sfp_spamcop
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

ANSWERS = fixture_json('sfp_spamcop/dns.json')['captured']


def looked_up(h):
    """The names the module resolved with sf.resolveHost, in order."""
    return [q['name'] for q in h.lookups if q['kind'] == 'A']


class TestModuleSpamcop(unittest.TestCase):

    def test_opts(self):
        module = sfp_spamcop()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_spamcop()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_spamcop()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_spamcop()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, opts=None):
        h = ModuleHarness(sfp_spamcop, self.default_options, opts=opts)
        for name, answers in ANSWERS.items():
            h.dns_answer('A', name, answers)
        return h

    def test_handleEvent_listed_ip_is_blacklisted_and_malicious(self):
        with self.harness() as h:
            errors = []
            h.module.error = errors.append
            events = h.run('IP_ADDRESS', '127.0.0.2')
        text = "SpamCop Blacklist [127.0.0.2]\n<SFURL>https://www.spamcop.net/w3m?action=checkblock&ip=127.0.0.2</SFURL>"
        self.assertEqual([
            ('BLACKLISTED_IPADDR', text),
            ('MALICIOUS_IPADDR', text),
        ], [(e.eventType, e.data) for e in events])
        self.assertEqual([], errors)

    def test_handleEvent_listed_affiliate(self):
        with self.harness() as h:
            events = h.run('AFFILIATE_IPADDR', '127.0.0.2')
        self.assertEqual(['BLACKLISTED_AFFILIATE_IPADDR', 'MALICIOUS_AFFILIATE_IPADDR'], [e.eventType for e in events])

    def test_handleEvent_not_listed_emits_nothing(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '127.0.0.1')
        self.assertEqual([], events)
        self.assertEqual(['1.0.0.127.bl.spamcop.net'], looked_up(h))

    def test_handleEvent_unexpected_answer_is_reported_not_emitted(self):
        with self.harness() as h:
            h.dns_answer('A', '10.2.0.192.bl.spamcop.net', ['127.0.0.10'])
            errors = []
            h.module.error = errors.append
            events = h.run('IP_ADDRESS', '192.0.2.10')
        self.assertEqual([], events)
        self.assertEqual(1, len(errors))

    def test_handleEvent_subnet_reports_listed_member(self):
        with self.harness() as h:
            events = h.run('NETBLOCK_MEMBER', '127.0.0.0/30')
        self.assertEqual(['BLACKLISTED_SUBNET', 'MALICIOUS_SUBNET'], [e.eventType for e in events])
        self.assertIn('[127.0.0.2]', events[0].data)

    def test_handleEvent_subnet_lookup_disabled(self):
        with self.harness(opts={'subnetlookup': False}) as h:
            events = h.run('NETBLOCK_MEMBER', '127.0.0.0/30')
        self.assertEqual([], events)
