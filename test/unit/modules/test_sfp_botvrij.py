# Fixtures (test/unit/modules/fixtures/sfp_botvrij/), real GETs of 2026-11-29 (lists dated 2026-02-03):
#   ioclist.domain    https://www.botvrij.eu/data/ioclist.domain (currently header only, no entries)
#   ioclist.hostname  https://www.botvrij.eu/data/ioclist.hostname
#   ioclist.ip-dst    https://www.botvrij.eu/data/ioclist.ip-dst
#   ioclist.ip-src    https://www.botvrij.eu/data/ioclist.ip-src (currently header only, no entries)
import unittest

from modules.sfp_botvrij import sfp_botvrij
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

LIST = r'^https://www\.botvrij\.eu/data/ioclist\.{}$'


class TestModulebotvrij(unittest.TestCase):

    def test_opts(self):
        module = sfp_botvrij()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_botvrij()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_botvrij()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_botvrij()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        h = ModuleHarness(sfp_botvrij, self.default_options, opts={**self.default_options, **opts},
                          target_value='spiderfoot.net', target_type='INTERNET_NAME')
        for name in ['domain', 'hostname', 'ip-dst', 'ip-src']:
            h.route(LIST.format(name.replace('-', r'\-')), text=fixture_text(f'sfp_botvrij/ioclist.{name}'))
        return h

    def test_handleEvent_listed_hostname(self):
        with self.harness() as h:
            events = h.run('INTERNET_NAME', 'API.wiresguard.com')

            text = ('botvrij.eu IOC List [API.wiresguard.com]\n'
                    '<SFURL>https://www.botvrij.eu/data/ioclist.hostname</SFURL>')
            self.assertEqual([('MALICIOUS_INTERNET_NAME', text), ('BLACKLISTED_INTERNET_NAME', text)],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual('API.wiresguard.com', events[0].sourceEvent.data)
            self.assertEqual(['https://www.botvrij.eu/data/ioclist.domain',
                              'https://www.botvrij.eu/data/ioclist.hostname'], h.urls())

    def test_handleEvent_listed_ip(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '59.110.7.32')

            text = 'botvrij.eu IOC List [59.110.7.32]\n<SFURL>https://www.botvrij.eu/data/ioclist.ip-dst</SFURL>'
            self.assertEqual([('MALICIOUS_IPADDR', text), ('BLACKLISTED_IPADDR', text)],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual(['https://www.botvrij.eu/data/ioclist.ip-dst'], h.urls())

    def test_handleEvent_listed_domain_and_source_ip(self):
        # Both lists are header-only today, so these entries follow the live line format by hand.
        with ModuleHarness(sfp_botvrij, self.default_options, opts=self.default_options) as h:
            h.route(LIST.format('domain'), text=fixture_text('sfp_botvrij/ioclist.domain')
                    + 'evil-update.example # domain - Some OSINT report (480)\n')
            h.route(LIST.format('ip-dst'), text=fixture_text('sfp_botvrij/ioclist.ip-dst'))
            h.route(LIST.format(r'ip\-src'), text=fixture_text('sfp_botvrij/ioclist.ip-src')
                    + '203.0.113.7 # ip-src - Some OSINT report (480)\n')

            h.run('INTERNET_NAME', 'Evil-Update.example')
            h.run('IP_ADDRESS', '203.0.113.7')

            self.assertEqual(['botvrij.eu IOC List [Evil-Update.example]\n'
                              '<SFURL>https://www.botvrij.eu/data/ioclist.domain</SFURL>'],
                             h.data('MALICIOUS_INTERNET_NAME'))
            self.assertEqual(['botvrij.eu IOC List [203.0.113.7]\n'
                              '<SFURL>https://www.botvrij.eu/data/ioclist.ip-src</SFURL>'],
                             h.data('BLACKLISTED_IPADDR'))
            # A match in the domain list needs no hostname list download.
            self.assertEqual(['https://www.botvrij.eu/data/ioclist.domain', 'https://www.botvrij.eu/data/ioclist.ip-dst',
                              'https://www.botvrij.eu/data/ioclist.ip-src'], h.urls())
            self.assertEqual([], h.unmatched)

    def test_handleEvent_affiliate_and_cohost_types(self):
        with self.harness() as h:
            h.run('AFFILIATE_INTERNET_NAME', 'api.skycloudcenter.com')
            h.run('CO_HOSTED_SITE', 'api.wiresguard.com')
            h.run('AFFILIATE_IPADDR', '95.179.213.0')

            self.assertEqual({'MALICIOUS_AFFILIATE_INTERNET_NAME', 'BLACKLISTED_AFFILIATE_INTERNET_NAME',
                              'MALICIOUS_COHOST', 'BLACKLISTED_COHOST',
                              'MALICIOUS_AFFILIATE_IPADDR', 'BLACKLISTED_AFFILIATE_IPADDR'}, h.types())
            # Each list is fetched once and then served from the cache.
            self.assertEqual(3, len(h.requests))

    def test_handleEvent_unlisted_and_comment_text_emit_nothing(self):
        with self.harness() as h:
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            # The trailing " # hostname - ..." comment must not become part of the value.
            self.assertEqual([], h.run('INTERNET_NAME', 'hostname'))
            self.assertFalse(h.module.errorState)

    def test_parseBlacklist(self):
        with self.harness() as h:
            self.assertEqual({'api.skycloudcenter.com', 'api.wiresguard.com'},
                             h.module.parseBlacklist(fixture_text('sfp_botvrij/ioclist.hostname')))
            self.assertEqual(set(), h.module.parseBlacklist(fixture_text('sfp_botvrij/ioclist.domain')))
            self.assertEqual(set(), h.module.parseBlacklist(None))

    def test_handleEvent_fetch_failure_sets_errorState(self):
        with ModuleHarness(sfp_botvrij, self.default_options, opts=self.default_options) as h:
            h.route(r'botvrij\.eu', text='<html>Not Found</html>', code=404)

            self.assertEqual([], h.run('INTERNET_NAME', 'api.wiresguard.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '59.110.7.32'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_disabled_checks_make_no_requests(self):
        with self.harness(checkaffiliates=False, checkcohosts=False) as h:
            self.assertEqual([], h.run('AFFILIATE_INTERNET_NAME', 'api.wiresguard.com'))
            self.assertEqual([], h.run('AFFILIATE_IPADDR', '59.110.7.32'))
            self.assertEqual([], h.run('CO_HOSTED_SITE', 'api.wiresguard.com'))
            self.assertEqual([], h.requests)
