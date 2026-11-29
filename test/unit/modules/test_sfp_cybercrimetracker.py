# Fixtures (test/unit/modules/fixtures/sfp_cybercrimetracker/):
#   all.txt  real GET https://cybercrime-tracker.net/all.php, 2026-11-29, trimmed to its first seven lines
#            (the feed starts with an empty line), two entries with spaces in the path, one .рф host the feed
#            serves double-encoded ("Ð¿Ñ€..."), the one entry whose host starts with "http", and the last
#            three "ip:port/path" lines
import unittest

from modules.sfp_cybercrimetracker import sfp_cybercrimetracker
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

LIST = r'^https://cybercrime-tracker\.net/all\.php$'


class TestModuleCybercrimetracker(unittest.TestCase):

    def test_opts(self):
        module = sfp_cybercrimetracker()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_cybercrimetracker()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_cybercrimetracker()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_cybercrimetracker()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        h = ModuleHarness(sfp_cybercrimetracker, self.default_options, opts={**self.default_options, **opts},
                          target_value='spiderfoot.net', target_type='INTERNET_NAME')
        h.route(LIST, text=fixture_text('sfp_cybercrimetracker/all.txt'))
        return h

    def test_handleEvent_listed_domain(self):
        with self.harness() as h:
            events = h.run('INTERNET_NAME', 'achillharpfestival.ie')

            text = ('CyberCrime-Tracker.net Malicious Submissions [achillharpfestival.ie]\n'
                    '<SFURL>https://cybercrime-tracker.net/index.php?search=achillharpfestival.ie</SFURL>')
            self.assertEqual([('MALICIOUS_INTERNET_NAME', text), ('BLACKLISTED_INTERNET_NAME', text)],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual('achillharpfestival.ie', events[0].sourceEvent.data)
            self.assertEqual(5, h.requests[0]['timeout'])

    def test_handleEvent_listed_ip_with_port(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '194.146.227.48')

            self.assertEqual(['MALICIOUS_IPADDR', 'BLACKLISTED_IPADDR'], [e.eventType for e in events])
            self.assertIn('[194.146.227.48]', events[0].data)

    def test_handleEvent_all_watched_types(self):
        with self.harness() as h:
            h.run('AFFILIATE_INTERNET_NAME', 'tresdaw.xyz')
            h.run('AFFILIATE_IPADDR', '5.182.86.32')
            h.run('CO_HOSTED_SITE', 'http-google.ddnsking.com')

            self.assertEqual({'MALICIOUS_AFFILIATE_INTERNET_NAME', 'BLACKLISTED_AFFILIATE_INTERNET_NAME',
                              'MALICIOUS_AFFILIATE_IPADDR', 'BLACKLISTED_AFFILIATE_IPADDR',
                              'MALICIOUS_COHOST', 'BLACKLISTED_COHOST'}, h.types())
            self.assertEqual(1, len(h.requests))

    def test_parseBlacklist(self):
        with self.harness() as h:
            hosts = h.module.parseBlacklist(fixture_text('sfp_cybercrimetracker/all.txt'))
            self.assertEqual({'5.182.86.32', '79.137.194.188', 'achillharpfestival.ie', 'unwaveringmedia.com',
                              '103.147.185.68', 'tresdaw.xyz', 'kihgah.xyz', 'http-google.ddnsking.com',
                              '194.146.227.48', '176.31.255.41', '80.248.208.162',
                              'приволжское-мпо-жкх.рф', 'xn-----dlcmedisedpsddekgx0g.xn--p1ai'}, hosts)
            self.assertEqual({'evil.example'}, h.module.parseBlacklist('http://Evil.Example:8080/panel/\r\n#x\n'))
            # A URL inside the path or query string is not the listed host.
            self.assertEqual({'gate.example', 'panel.example'},
                             h.module.parseBlacklist('gate.example/cp.php?u=http://other.example/x\n'
                                                     'HTTPS://panel.example/redirect/https://third.example/\n'))

    def test_handleEvent_body_that_is_not_utf8(self):
        # fetchUrl returns bytes when the body does not decode as UTF-8; that must not crash the module.
        with ModuleHarness(sfp_cybercrimetracker, self.default_options, opts=self.default_options) as h:
            h.route(LIST, resp=lambda url, kwargs: {'code': '200', 'status': None, 'headers': {}, 'realurl': url,
                                                    'content': b'tresdaw.xyz/panel/\nbad\xe9host.example/x\n'})

            events = h.run('INTERNET_NAME', 'tresdaw.xyz')

            self.assertEqual(['MALICIOUS_INTERNET_NAME', 'BLACKLISTED_INTERNET_NAME'], [e.eventType for e in events])
            self.assertFalse(h.module.errorState)

    def test_handleEvent_idn_host_matches_unicode_and_punycode(self):
        with self.harness() as h:
            h.run('INTERNET_NAME', 'приволжское-мпо-жкх.рф')
            h.run('CO_HOSTED_SITE', 'XN-----DLCMEDISEDPSDDEKGX0G.XN--P1AI')

            self.assertEqual(1, len(h.data('MALICIOUS_INTERNET_NAME')))
            self.assertEqual(1, len(h.data('MALICIOUS_COHOST')))

    def test_hostForms_keeps_genuine_unicode(self):
        with self.harness() as h:
            # Real UTF-8 (Turkish s-cedilla, u-umlaut) must not be "repaired".
            self.assertEqual(['şirket.com.tr', 'xn--irket-idb.com.tr'], h.module.hostForms('Şirket.com.tr'))
            self.assertEqual(['güvenlik.com.tr', 'xn--gvenlik-n2a.com.tr'], h.module.hostForms('güvenlik.com.tr'))
            self.assertEqual(['example.com'], h.module.hostForms('EXAMPLE.com'))

    def test_handleEvent_unlisted_emits_nothing(self):
        with self.harness() as h:
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_fetch_failure_sets_errorState(self):
        with ModuleHarness(sfp_cybercrimetracker, self.default_options, opts=self.default_options) as h:
            h.route(LIST, text='', code=403)

            self.assertEqual([], h.run('INTERNET_NAME', 'achillharpfestival.ie'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('INTERNET_NAME', 'tresdaw.xyz'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_disabled_checks_make_no_requests(self):
        with self.harness(checkaffiliates=False, checkcohosts=False) as h:
            self.assertEqual([], h.run('AFFILIATE_INTERNET_NAME', 'tresdaw.xyz'))
            self.assertEqual([], h.run('AFFILIATE_IPADDR', '5.182.86.32'))
            self.assertEqual([], h.run('CO_HOSTED_SITE', 'tresdaw.xyz'))
            self.assertEqual([], h.requests)

    def test_handleEvent_panel_on_multi_tenant_host_is_not_reported(self):
        # A panel URL on sites.google.com or github.com is one tenant's page; a
        # tenant's own subdomain (*.github.io) is the tenant's host and still counts.
        feed = '\n'.join(['sites.google.com/view/panel/gate.php', 'http://GitHub.com/someone/c2/login.php',
                          'bit.ly:80/abc', 'someone.github.io/panel/', 'tresdaw.xyz/panel/'])
        with ModuleHarness(sfp_cybercrimetracker, self.default_options, opts=self.default_options) as h:
            h.route(LIST, text=feed)
            for host in ['sites.google.com', 'github.com', 'bit.ly']:
                self.assertEqual([], h.run('INTERNET_NAME', host), host)
                # Another spelling: the module skips data it has already checked, so the same
                # string again would come back empty whatever the list says.
                self.assertEqual([], h.run('CO_HOSTED_SITE', host.upper()), host)
            self.assertEqual(['MALICIOUS_COHOST', 'BLACKLISTED_COHOST'],
                             [e.eventType for e in h.run('CO_HOSTED_SITE', 'Someone.GitHub.io')])
            self.assertEqual(2, len(h.run('INTERNET_NAME', 'someone.github.io')))
            self.assertEqual(2, len(h.run('INTERNET_NAME', 'tresdaw.xyz')))
            self.assertEqual({'sites.google.com', 'github.com', 'bit.ly'}, h.module.ignoredHosts)
            # The list is fetched and parsed once per scan.
            self.assertEqual(1, len(h.requests))
