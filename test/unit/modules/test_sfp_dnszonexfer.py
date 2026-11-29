# Fixture (test/unit/modules/fixtures/sfp_dnszonexfer/), captured 2026-11-29:
#   zonetransfer.me.axfr.txt - dns.query.xfr('81.4.108.41', 'zonetransfer.me')
#                              against nsztm1.digi.ninja (DigiNinja's public
#                              zone-transfer training domain), Message.to_text()
#                              of the single AXFR response message
import unittest
from unittest import mock

import dns.exception
import dns.message
import dns.name
import dns.query

from modules.sfp_dnszonexfer import sfp_dnszonexfer
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

ZONE_HOSTS = [
    'alltcpportsopen.firewall.test.zonetransfer.me', 'asfdbbox.zonetransfer.me',
    'canberra-office.zonetransfer.me', 'dc-office.zonetransfer.me', 'deadbeef.zonetransfer.me',
    'email.zonetransfer.me', 'home.zonetransfer.me', 'intns1.zonetransfer.me', 'intns2.zonetransfer.me',
    'ipv6actnow.org.zonetransfer.me', 'office.zonetransfer.me', 'owa.zonetransfer.me',
    'staging.zonetransfer.me', 'testing.zonetransfer.me', 'vpn.zonetransfer.me', 'www.zonetransfer.me',
]


def axfr_messages():
    origin = dns.name.from_text('zonetransfer.me')
    return [dns.message.from_text(fixture_text('sfp_dnszonexfer/zonetransfer.me.axfr.txt'),
                                  origin=origin, relativize=True)]


class TestModuleDnsZoneXfer(unittest.TestCase):

    def test_opts(self):
        module = sfp_dnszonexfer()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_dnszonexfer()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_dnszonexfer()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_dnszonexfer()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        h = ModuleHarness(sfp_dnszonexfer, self.default_options, opts=opts, target_value='zonetransfer.me')
        h.dns_answer('A', 'nsztm1.digi.ninja', ['81.4.108.41'])
        return h

    def test_handleEvent_zone_transfer_reports_hosts(self):
        with self.harness(timeout=12) as h, \
                mock.patch.object(dns.query, 'xfr', return_value=axfr_messages()) as xfr:
            events = h.run('PROVIDER_DNS', 'nsztm1.digi.ninja')

            xfr.assert_called_once_with('81.4.108.41', 'zonetransfer.me', timeout=12)
            raw = h.data('RAW_DNS_RECORDS')
            self.assertEqual(1, len(raw))
            self.assertIn('@ 7200 IN SOA nsztm1.digi.ninja. robin.digi.ninja.', raw[0])
            self.assertIn('www 7200 IN A 167.172.5.31', raw[0])
            # Every name with an A, AAAA or CNAME record, made absolute. The old
            # parser only looked at the first record of each name, so it missed
            # email.zonetransfer.me and reported AFSDB-only names.
            self.assertCountEqual(ZONE_HOSTS, h.data('INTERNET_NAME'))
            self.assertNotIn('asfdbauthdns.zonetransfer.me', h.data('INTERNET_NAME'))
            self.assertNotIn('zonetransfer.me', h.data('INTERNET_NAME'))
            self.assertTrue(all(e.sourceEvent.data == 'nsztm1.digi.ninja' for e in events))

    def test_handleEvent_nameserver_ip_is_used_directly(self):
        with self.harness() as h, mock.patch.object(dns.query, 'xfr', return_value=axfr_messages()) as xfr:
            h.run('PROVIDER_DNS', '81.4.108.41')
            xfr.assert_called_once_with('81.4.108.41', 'zonetransfer.me', timeout=30)

    def test_handleEvent_refused_transfer_emits_nothing(self):
        with self.harness() as h, \
                mock.patch.object(dns.query, 'xfr', side_effect=dns.exception.FormError('No answer or RRset not for qname')):
            self.assertEqual([], h.run('PROVIDER_DNS', 'nsztm1.digi.ninja'))

    def test_handleEvent_unresolvable_nameserver(self):
        with self.harness() as h, mock.patch.object(dns.query, 'xfr') as xfr:
            self.assertEqual([], h.run('PROVIDER_DNS', 'ns1.digitalocean.com'))
            xfr.assert_not_called()

    def test_handleEvent_skips_own_and_duplicate_events(self):
        with self.harness() as h, mock.patch.object(dns.query, 'xfr', return_value=axfr_messages()) as xfr:
            h.module.handleEvent(h.event('PROVIDER_DNS', 'nsztm1.digi.ninja', module='sfp_dnszonexfer'))
            xfr.assert_not_called()
            h.run('PROVIDER_DNS', 'nsztm1.digi.ninja')
            h.run('PROVIDER_DNS', 'nsztm1.digi.ninja')
            self.assertEqual(1, xfr.call_count)
