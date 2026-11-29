# Fixtures (test/unit/modules/fixtures/sfp_blocklistde/):
#   all.txt  real GET https://lists.blocklist.de/lists/all.txt, 2026-11-29, trimmed to its first eight IPv4
#            lines, three IPv6 lines and the last two lines (no trailing newline, as served)
import unittest

from modules.sfp_blocklistde import sfp_blocklistde
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

LIST = r'^https://lists\.blocklist\.de/lists/all\.txt$'
SFURL = '<SFURL>https://lists.blocklist.de/lists/all.txt</SFURL>'


class TestModuleBlocklistde(unittest.TestCase):

    def test_opts(self):
        module = sfp_blocklistde()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_blocklistde()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_blocklistde()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_blocklistde()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        h = ModuleHarness(sfp_blocklistde, self.default_options, opts={**self.default_options, **opts},
                          target_value='spiderfoot.net', target_type='INTERNET_NAME')
        h.route(LIST, text=fixture_text('sfp_blocklistde/all.txt'))
        return h

    def test_handleEvent_listed_ipv4(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '1.12.207.124')

            text = f'blocklist.de [1.12.207.124]\n{SFURL}'
            self.assertEqual([('MALICIOUS_IPADDR', text), ('BLACKLISTED_IPADDR', text)],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual('1.12.207.124', events[0].sourceEvent.data)

    def test_handleEvent_last_line_without_newline_is_listed(self):
        with self.harness() as h:
            self.assertEqual(2, len(h.run('IP_ADDRESS', '176.221.42.32')))

    def test_handleEvent_listed_ipv6_in_other_notation(self):
        with self.harness() as h:
            events = h.run('IPV6_ADDRESS', '2001:41D0:020A:0900:0000:0000:0000:14B5')

            self.assertEqual(['MALICIOUS_IPADDR', 'BLACKLISTED_IPADDR'], [e.eventType for e in events])

    def test_handleEvent_netblocks_and_affiliates(self):
        with self.harness() as h:
            h.run('NETBLOCK_OWNER', '1.12.0.0/16')
            h.run('NETBLOCK_MEMBER', '1.13.156.0/24')
            h.run('NETBLOCKV6_OWNER', '2001:41d0:305:2100::/64')
            h.run('AFFILIATE_IPADDR', '1.1.220.166')
            h.run('AFFILIATE_IPV6_ADDRESS', '2001:41d0:305:2100::56a2')

            self.assertEqual([f'blocklist.de [1.12.0.0/16]\n{SFURL}',
                              f'blocklist.de [2001:41d0:305:2100::/64]\n{SFURL}'],
                             h.data('MALICIOUS_NETBLOCK'))
            self.assertEqual([f'blocklist.de [1.13.156.0/24]\n{SFURL}'], h.data('BLACKLISTED_SUBNET'))
            self.assertEqual(2, len(h.data('MALICIOUS_AFFILIATE_IPADDR')))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_unlisted_emits_nothing(self):
        with self.harness() as h:
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertEqual([], h.run('IPV6_ADDRESS', '2001:4860:4860::8888'))
            self.assertEqual([], h.run('NETBLOCK_OWNER', '8.8.8.0/24'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_fetch_failure_sets_errorState(self):
        for code, body in [(500, 'error'), (200, None)]:
            with self.subTest(code=code), ModuleHarness(sfp_blocklistde, self.default_options,
                                                        opts=self.default_options) as h:
                h.route(LIST, text=body, code=code)

                self.assertEqual([], h.run('IP_ADDRESS', '1.12.207.124'))
                self.assertTrue(h.module.errorState)
                self.assertEqual([], h.run('IP_ADDRESS', '1.12.252.163'))
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_disabled_checks_make_no_requests(self):
        with self.harness(checkaffiliates=False, checknetblocks=False, checksubnets=False) as h:
            for etype, data in [('AFFILIATE_IPADDR', '1.1.220.166'), ('NETBLOCK_OWNER', '1.12.0.0/16'),
                                ('NETBLOCK_MEMBER', '1.12.0.0/16')]:
                self.assertEqual([], h.run(etype, data))
            self.assertEqual([], h.requests)
