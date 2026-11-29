# Fixtures (test/unit/modules/fixtures/sfp_cinsscore/):
#   ci-badguys.txt  real GET https://cinsscore.com/list/ci-badguys.txt, 2026-11-29, first twelve lines
import unittest

from modules.sfp_cinsscore import sfp_cinsscore
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

LIST = r'^https://cinsscore\.com/list/ci-badguys\.txt$'
SFURL = '<SFURL>https://cinsscore.com/list/ci-badguys.txt</SFURL>'


class TestModuleCinsscore(unittest.TestCase):

    def test_opts(self):
        module = sfp_cinsscore()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_cinsscore()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_cinsscore()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_cinsscore()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        h = ModuleHarness(sfp_cinsscore, self.default_options, opts={**self.default_options, **opts},
                          target_value='spiderfoot.net', target_type='INTERNET_NAME')
        h.route(LIST, text=fixture_text('sfp_cinsscore/ci-badguys.txt'))
        return h

    def test_handleEvent_listed_ip(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '1.193.63.121')

            text = f'cinsscore.com [1.193.63.121]\n{SFURL}'
            self.assertEqual([('MALICIOUS_IPADDR', text), ('BLACKLISTED_IPADDR', text)],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual('1.193.63.121', events[0].sourceEvent.data)

    def test_handleEvent_netblocks_and_affiliates(self):
        with self.harness() as h:
            h.run('NETBLOCK_OWNER', '1.193.63.0/24')
            h.run('NETBLOCK_MEMBER', '1.20.151.0/24')
            h.run('AFFILIATE_IPADDR', '1.14.3.170')

            self.assertEqual([f'cinsscore.com [1.193.63.0/24]\n{SFURL}'], h.data('MALICIOUS_NETBLOCK'))
            self.assertEqual([f'cinsscore.com [1.193.63.0/24]\n{SFURL}'], h.data('BLACKLISTED_NETBLOCK'))
            self.assertEqual([f'cinsscore.com [1.20.151.0/24]\n{SFURL}'], h.data('MALICIOUS_SUBNET'))
            self.assertEqual([f'cinsscore.com [1.14.3.170]\n{SFURL}'], h.data('BLACKLISTED_AFFILIATE_IPADDR'))
            # The list is cached after the first download.
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_unlisted_emits_nothing(self):
        with self.harness() as h:
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            # A prefix of a listed address is not a match.
            self.assertEqual([], h.run('IP_ADDRESS', '1.193.63.1'))
            self.assertEqual([], h.run('NETBLOCK_OWNER', '8.8.8.0/24'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_fetch_failure_sets_errorState(self):
        for code, body in [(404, '<html>404</html>'), (200, None)]:
            with self.subTest(code=code), ModuleHarness(sfp_cinsscore, self.default_options,
                                                        opts=self.default_options) as h:
                h.route(LIST, text=body, code=code)

                self.assertEqual([], h.run('IP_ADDRESS', '1.193.63.121'))
                self.assertTrue(h.module.errorState)
                self.assertEqual([], h.run('IP_ADDRESS', '1.14.3.170'))
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_disabled_checks_make_no_requests(self):
        with self.harness(checkaffiliates=False, checknetblocks=False, checksubnets=False) as h:
            for etype, data in [('AFFILIATE_IPADDR', '1.14.3.170'), ('NETBLOCK_OWNER', '1.193.63.0/24'),
                                ('NETBLOCK_MEMBER', '1.193.63.0/24')]:
                self.assertEqual([], h.run(etype, data))
            self.assertEqual([], h.requests)
