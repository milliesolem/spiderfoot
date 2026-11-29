# Fixtures (test/unit/modules/fixtures/sfp_greensnow/):
#   greensnow.txt  real GET https://blocklist.greensnow.co/greensnow.txt, 2026-11-29, first ten lines
import unittest

from modules.sfp_greensnow import sfp_greensnow
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

LIST = r'^https://blocklist\.greensnow\.co/greensnow\.txt$'


class TestModuleGreensnow(unittest.TestCase):

    def test_opts(self):
        module = sfp_greensnow()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_greensnow()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_greensnow()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_greensnow()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        h = ModuleHarness(sfp_greensnow, self.default_options, opts={**self.default_options, **opts},
                          target_value='spiderfoot.net', target_type='INTERNET_NAME')
        h.route(LIST, text=fixture_text('sfp_greensnow/greensnow.txt'))
        return h

    def test_handleEvent_listed_ip_links_to_view_page(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '79.124.58.134')

            text = 'greensnow.co [79.124.58.134]\n<SFURL>https://greensnow.co/view/79.124.58.134</SFURL>'
            self.assertEqual([('MALICIOUS_IPADDR', text), ('BLACKLISTED_IPADDR', text)],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual('79.124.58.134', events[0].sourceEvent.data)

    def test_handleEvent_netblock_links_to_first_listed_ip(self):
        with self.harness() as h:
            h.run('NETBLOCK_OWNER', '79.124.40.0/24')
            h.run('NETBLOCK_MEMBER', '39.105.15.0/24')
            h.run('AFFILIATE_IPADDR', '5.2.124.162')

            self.assertEqual(['greensnow.co [79.124.40.0/24]\n<SFURL>https://greensnow.co/view/79.124.40.162</SFURL>'],
                             h.data('MALICIOUS_NETBLOCK'))
            self.assertEqual(['greensnow.co [39.105.15.0/24]\n<SFURL>https://greensnow.co/view/39.105.15.222</SFURL>'],
                             h.data('BLACKLISTED_SUBNET'))
            self.assertEqual(['greensnow.co [5.2.124.162]\n<SFURL>https://greensnow.co/view/5.2.124.162</SFURL>'],
                             h.data('MALICIOUS_AFFILIATE_IPADDR'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_unlisted_emits_nothing(self):
        with self.harness() as h:
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertEqual([], h.run('NETBLOCK_OWNER', '8.8.8.0/24'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_fetch_failure_sets_errorState(self):
        with ModuleHarness(sfp_greensnow, self.default_options, opts=self.default_options) as h:
            h.route(LIST, text='Bad Gateway', code=502)

            self.assertEqual([], h.run('IP_ADDRESS', '79.124.58.134'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '5.2.124.162'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_disabled_checks_make_no_requests(self):
        with self.harness(checkaffiliates=False, checknetblocks=False, checksubnets=False) as h:
            for etype, data in [('AFFILIATE_IPADDR', '5.2.124.162'), ('NETBLOCK_OWNER', '79.124.40.0/24'),
                                ('NETBLOCK_MEMBER', '79.124.40.0/24')]:
                self.assertEqual([], h.run(etype, data))
            self.assertEqual([], h.requests)
