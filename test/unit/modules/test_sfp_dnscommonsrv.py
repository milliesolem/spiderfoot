# Fixtures (test/unit/modules/fixtures/sfp_dnscommonsrv/), SRV answers captured
# with dnspython (Resolver.resolve(...).response.to_text()) on 2026-11-29:
#   _imaps._tcp / _submission._tcp / _pop3s._tcp / _caldav._tcp / _caldavs._tcp.gmail.com
#   _imap._tcp / _pop3._tcp.gmail.com  - "0 0 0 ." (service decidedly not available)
#   _xmpp-client._tcp / _xmpp-server._tcp.jabber.org
# Every other SRV name the module tries answered NXDOMAIN at capture time.
import unittest
from unittest import mock

import dns.message
import dns.resolver

from modules.sfp_dnscommonsrv import sfp_dnscommonsrv
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_path, fixture_text


def fake_resolver(calls):
    """Answer Resolver.resolve() from the captured SRV fixtures, NXDOMAIN otherwise."""
    def resolve(self, qname, rdtype='A', *args, **kwargs):
        calls.append((str(qname), rdtype, kwargs))
        name = f"sfp_dnscommonsrv/{qname}.SRV.txt"
        if not fixture_path(name).exists():
            raise dns.resolver.NXDOMAIN()
        return dns.message.from_text(fixture_text(name)).answer[0]
    return resolve


class TestModuleDnsCommonSrv(unittest.TestCase):

    def test_opts(self):
        module = sfp_dnscommonsrv()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_dnscommonsrv()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_dnscommonsrv()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_dnscommonsrv()
        self.assertIsInstance(module.producedEvents(), list)

    def test_producedEvents_include_dns_srv(self):
        self.assertIn('DNS_SRV', sfp_dnscommonsrv().producedEvents())

    def test_handleEvent_reports_srv_records_and_targets(self):
        calls = []
        with ModuleHarness(sfp_dnscommonsrv, self.default_options, target_value='gmail.com') as h, \
                mock.patch.object(dns.resolver.Resolver, 'resolve', fake_resolver(calls)):
            events = h.run('DOMAIN_NAME', 'gmail.com')

            self.assertEqual(
                ['_submission._tcp.gmail.com', '_imaps._tcp.gmail.com', '_pop3s._tcp.gmail.com',
                 '_caldav._tcp.gmail.com', '_caldavs._tcp.gmail.com'],
                h.data('DNS_SRV'))
            self.assertEqual(['smtp.gmail.com', 'imap.gmail.com', 'pop.gmail.com'], h.data('INTERNET_NAME'))
            # _caldav and _caldavs both point at calendar.google.com; it is reported once.
            self.assertEqual(['calendar.google.com'], h.data('AFFILIATE_INTERNET_NAME'))
            self.assertTrue(all(e.sourceEvent.data == 'gmail.com' for e in events))

            # Every query carries an overall time budget (the old timeout= keyword
            # raised TypeError in dnspython 2 so no SRV record was ever found).
            self.assertEqual(len(sfp_dnscommonsrv.commonsrv), len(calls))
            self.assertTrue(all(c[1] == 'SRV' and c[2] == {'lifetime': 10} for c in calls))

    def test_handleEvent_null_target_is_not_reported(self):
        with ModuleHarness(sfp_dnscommonsrv, self.default_options, target_value='gmail.com') as h, \
                mock.patch.object(dns.resolver.Resolver, 'resolve', fake_resolver([])):
            h.run('DOMAIN_NAME', 'gmail.com')
            self.assertNotIn('_imap._tcp.gmail.com', h.data('DNS_SRV'))
            self.assertNotIn('_pop3._tcp.gmail.com', h.data('DNS_SRV'))
            self.assertNotIn('', h.data('INTERNET_NAME'))

    def test_handleEvent_xmpp_hosts(self):
        with ModuleHarness(sfp_dnscommonsrv, self.default_options, target_value='jabber.org') as h, \
                mock.patch.object(dns.resolver.Resolver, 'resolve', fake_resolver([])):
            h.run('INTERNET_NAME', 'jabber.org')
            self.assertEqual(['_xmpp-client._tcp.jabber.org', '_xmpp-server._tcp.jabber.org'], h.data('DNS_SRV'))
            # Both services point at one host, which is reported once.
            self.assertEqual(['scarlet.jabber.org'], h.data('INTERNET_NAME'))

    def test_handleEvent_target_that_is_the_queried_name(self):
        # Small XMPP and mail sites often point SRV records at the domain itself.
        answer = dns.message.from_text(
            "id 1\nopcode QUERY\nrcode NOERROR\nflags QR RD RA\n;QUESTION\n_xmpp-client._tcp.example.org. IN SRV\n"
            ";ANSWER\n_xmpp-client._tcp.example.org. 300 IN SRV 5 0 5222 Example.org.\n").answer[0]

        def resolve(resolver, qname, rdtype='A', **kwargs):
            if str(qname) == '_xmpp-client._tcp.example.org':
                return answer
            raise dns.resolver.NXDOMAIN()

        with ModuleHarness(sfp_dnscommonsrv, self.default_options, target_value='example.org') as h, \
                mock.patch.object(dns.resolver.Resolver, 'resolve', resolve):
            h.run('DOMAIN_NAME', 'example.org')
            self.assertEqual(['_xmpp-client._tcp.example.org'], h.data('DNS_SRV'))
            self.assertEqual([], h.data('INTERNET_NAME'))
            self.assertEqual([], h.data('AFFILIATE_INTERNET_NAME'))

    def test_handleEvent_no_srv_records(self):
        with ModuleHarness(sfp_dnscommonsrv, self.default_options, target_value='spiderfoot.net') as h, \
                mock.patch.object(dns.resolver.Resolver, 'resolve', side_effect=dns.resolver.NoAnswer()):
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))

    def test_handleEvent_resolver_timeout_is_not_fatal(self):
        with ModuleHarness(sfp_dnscommonsrv, self.default_options, target_value='spiderfoot.net') as h, \
                mock.patch.object(dns.resolver.Resolver, 'resolve', side_effect=dns.resolver.LifetimeTimeout()):
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_skips_own_and_duplicate_events(self):
        calls = []
        with ModuleHarness(sfp_dnscommonsrv, self.default_options, target_value='gmail.com') as h, \
                mock.patch.object(dns.resolver.Resolver, 'resolve', fake_resolver(calls)):
            h.module.handleEvent(h.event('INTERNET_NAME', 'gmail.com', module='sfp_dnscommonsrv'))
            self.assertEqual([], calls)
            h.run('DOMAIN_NAME', 'gmail.com')
            n = len(calls)
            h.run('INTERNET_NAME', 'gmail.com')
            self.assertEqual(n, len(calls))

    def test_handleEvent_uses_configured_dns_server(self):
        seen = []

        def resolve(resolver, qname, rdtype='A', **kwargs):
            seen.append(list(resolver.nameservers))
            raise dns.resolver.NXDOMAIN()

        with ModuleHarness(sfp_dnscommonsrv, self.default_options, opts={'_dnsserver': '9.9.9.9'},
                           target_value='gmail.com') as h, \
                mock.patch.object(dns.resolver.Resolver, 'resolve', resolve):
            h.run('DOMAIN_NAME', 'gmail.com')
            self.assertEqual(['9.9.9.9'], seen[0])
