# Fixtures (test/unit/modules/fixtures/sfp_emergingthreats/):
#   compromised-ips.txt  real GET https://rules.emergingthreats.net/blockrules/compromised-ips.txt,
#                        2026-11-29 (list dated 2026-11-27), first ten lines
import unittest

from modules.sfp_emergingthreats import sfp_emergingthreats
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

LIST = r'^https://rules\.emergingthreats\.net/blockrules/compromised-ips\.txt$'
SFURL = '<SFURL>https://rules.emergingthreats.net/blockrules/compromised-ips.txt</SFURL>'


class TestModuleEmergingthreats(unittest.TestCase):

    def test_opts(self):
        module = sfp_emergingthreats()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_emergingthreats()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_emergingthreats()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_emergingthreats()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        h = ModuleHarness(sfp_emergingthreats, self.default_options, opts={**self.default_options, **opts},
                          target_value='spiderfoot.net', target_type='INTERNET_NAME')
        h.route(LIST, text=fixture_text('sfp_emergingthreats/compromised-ips.txt'))
        return h

    def test_handleEvent_listed_ip(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '101.47.134.75')

            text = f'EmergingThreats.net [101.47.134.75]\n{SFURL}'
            self.assertEqual([('MALICIOUS_IPADDR', text), ('BLACKLISTED_IPADDR', text)],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual('101.47.134.75', events[0].sourceEvent.data)

    def test_handleEvent_netblocks_and_affiliates(self):
        with self.harness() as h:
            h.run('NETBLOCK_OWNER', '101.32.0.0/16')
            h.run('NETBLOCK_MEMBER', '101.96.192.0/24')
            h.run('AFFILIATE_IPADDR', '101.59.102.62')

            self.assertEqual([f'EmergingThreats.net [101.32.0.0/16]\n{SFURL}'], h.data('MALICIOUS_NETBLOCK'))
            self.assertEqual([f'EmergingThreats.net [101.96.192.0/24]\n{SFURL}'], h.data('BLACKLISTED_SUBNET'))
            self.assertEqual([f'EmergingThreats.net [101.59.102.62]\n{SFURL}'], h.data('MALICIOUS_AFFILIATE_IPADDR'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_unlisted_emits_nothing(self):
        with self.harness() as h:
            self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
            self.assertEqual([], h.run('NETBLOCK_MEMBER', '1.1.1.0/24'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_fetch_failure_sets_errorState(self):
        with ModuleHarness(sfp_emergingthreats, self.default_options, opts=self.default_options) as h:
            h.route(LIST, text=None, code=None)

            self.assertEqual([], h.run('IP_ADDRESS', '101.47.134.75'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '101.59.102.62'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_disabled_checks_make_no_requests(self):
        with self.harness(checkaffiliates=False, checknetblocks=False, checksubnets=False) as h:
            for etype, data in [('AFFILIATE_IPADDR', '101.59.102.62'), ('NETBLOCK_OWNER', '101.32.0.0/16'),
                                ('NETBLOCK_MEMBER', '101.32.0.0/16')]:
                self.assertEqual([], h.run(etype, data))
            self.assertEqual([], h.requests)
