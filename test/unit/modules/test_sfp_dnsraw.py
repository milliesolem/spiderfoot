# Fixtures (test/unit/modules/fixtures/sfp_dnsraw/), captured 2026-11-29 with
# dns.query.udp_with_fallback(dns.message.make_query(name, type), resolver)
# and saved as Message.to_text():
#   spiderfoot.net_{CNAME,MX,NS,TXT}.txt - MX at Proton, NS at DigitalOcean,
#                                          SPF with an _spf include
#   www.spiderfoot.net_CNAME.txt         - CNAME to Vercel
#   example.com_{MX,NS,TXT}.txt          - null MX "0 ." (RFC 7505), "v=spf1 -all"
#   github.com_TXT.txt                   - SPF split over two character-strings in
#                                          the middle of "servers.mcsv.net" (trimmed
#                                          to the SPF and two other TXT records)
#   hosts.json                           - A/AAAA answers for the hosts above
import unittest
from unittest import mock

import dns.exception
import dns.message
import dns.query
import dns.rdatatype

from modules.sfp_dnsraw import sfp_dnsraw
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_path, fixture_text


def fake_udp(calls):
    """Answer udp_with_fallback() from the captured responses; empty NOERROR otherwise."""
    def udp_with_fallback(q, where, timeout=None, **kwargs):
        qname = q.question[0].name.to_text(omit_final_dot=True)
        rdtype = dns.rdatatype.to_text(q.question[0].rdtype)
        calls.append((qname, rdtype, where))
        name = f"sfp_dnsraw/{qname}_{rdtype}.txt"
        if fixture_path(name).exists():
            return dns.message.from_text(fixture_text(name)), False
        return dns.message.make_response(q), False
    return udp_with_fallback


def load_dns(h):
    for kind, answers in fixture_json('sfp_dnsraw/hosts.json').items():
        for host, addrs in answers.items():
            h.dns_answer(kind, host, addrs)


class TestModuleDnsRaw(unittest.TestCase):

    def test_opts(self):
        module = sfp_dnsraw()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_dnsraw()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_dnsraw()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_dnsraw()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target, **opts):
        return ModuleHarness(sfp_dnsraw, self.default_options, opts={'_dnsserver': '1.1.1.1', **opts},
                             target_value=target, target_type='INTERNET_NAME')

    def test_handleEvent_domain_records(self):
        calls = []
        with self.harness('spiderfoot.net') as h, mock.patch.object(dns.query, 'udp_with_fallback', fake_udp(calls)):
            load_dns(h)
            events = h.run('DOMAIN_NAME', 'spiderfoot.net')

            self.assertEqual([('spiderfoot.net', t, '1.1.1.1') for t in ['CNAME', 'MX', 'NS', 'TXT']], calls)
            self.assertEqual(3, len(h.data('RAW_DNS_RECORDS')))
            self.assertIn('spiderfoot.net. 8870 IN MX 10 mail.protonmail.ch.', h.data('RAW_DNS_RECORDS')[0])
            self.assertEqual(['mail.protonmail.ch', 'mailsec.protonmail.ch'], h.data('PROVIDER_MAIL'))
            self.assertEqual(['ns3.digitalocean.com', 'ns2.digitalocean.com', 'ns1.digitalocean.com'],
                             h.data('PROVIDER_DNS'))
            self.assertEqual(['protonmail-verification=833bf01c36ac7f3bca7f1da3f5c5437c8ed47f13',
                              'google-site-verification=0-sRWlSBGkThCz0IrS3Zp63yg5Suo4q7cryTn3MKAbE',
                              'v=spf1 include:_spf.protonmail.ch include:mailgun.org ~all'],
                             h.data('DNS_TEXT'))
            self.assertEqual(['v=spf1 include:_spf.protonmail.ch include:mailgun.org ~all'], h.data('DNS_SPF'))
            # _spf.protonmail.ch is a policy name, not a host, and is skipped.
            self.assertEqual(['mail.protonmail.ch', 'mailsec.protonmail.ch', 'ns3.digitalocean.com',
                              'ns2.digitalocean.com', 'ns1.digitalocean.com', 'mailgun.org'],
                             h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual([], h.data('AFFILIATE_INTERNET_NAME_UNRESOLVED'))
            self.assertTrue(all(e.sourceEvent.data == 'spiderfoot.net' for e in events))

    def test_handleEvent_cname_of_host(self):
        with self.harness('spiderfoot.net') as h, mock.patch.object(dns.query, 'udp_with_fallback', fake_udp([])):
            h.run('INTERNET_NAME', 'www.spiderfoot.net')
            self.assertEqual(['www.spiderfoot.net. 1698 IN CNAME 66839f30cc7d4e8b.vercel-dns-016.com.'],
                             h.data('RAW_DNS_RECORDS'))
            # Vercel's per-project name did not resolve when the fixture was captured.
            self.assertEqual(['66839f30cc7d4e8b.vercel-dns-016.com'], h.data('AFFILIATE_INTERNET_NAME_UNRESOLVED'))

    def test_handleEvent_null_mx_and_strict_spf(self):
        with self.harness('example.com') as h, mock.patch.object(dns.query, 'udp_with_fallback', fake_udp([])):
            load_dns(h)
            h.run('DOMAIN_NAME', 'example.com')
            self.assertEqual([], h.data('PROVIDER_MAIL'))
            self.assertEqual(['hera.ns.cloudflare.com', 'elliott.ns.cloudflare.com'], h.data('PROVIDER_DNS'))
            self.assertEqual(['v=spf1 -all'], h.data('DNS_SPF'))
            self.assertIn('_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9', h.data('DNS_TEXT'))
            self.assertNotIn('', h.data('AFFILIATE_INTERNET_NAME') + h.data('AFFILIATE_INTERNET_NAME_UNRESOLVED'))

    def test_handleEvent_spf_split_over_strings(self):
        with self.harness('github.com', verify=False) as h, \
                mock.patch.object(dns.query, 'udp_with_fallback', fake_udp([])):
            h.run('DOMAIN_NAME', 'github.com')
            spf = h.data('DNS_SPF')
            self.assertEqual(1, len(spf))
            self.assertIn('include:servers.mcsv.net include:mktomail.com', spf[0])
            self.assertTrue(spf[0].endswith('~all'))
            self.assertEqual(['spf.protection.outlook.com', 'mail.zendesk.com', 'servers.mcsv.net',
                              'mktomail.com', 'sendgrid.net'],
                             h.data('AFFILIATE_INTERNET_NAME'))

    def test_handleEvent_spf_redirect_and_trailing_include(self):
        response = dns.message.from_text(
            "id 1\nopcode QUERY\nrcode NOERROR\nflags QR RD RA\n;QUESTION\nspiderfoot.net. IN TXT\n;ANSWER\n"
            'spiderfoot.net. 300 IN TXT "v=spf1 include:mailgun.org"\n'
            'spiderfoot.net. 300 IN TXT "spf2.0/pra redirect=spf.mail.spiderfoot.net"\n')
        with self.harness('spiderfoot.net', verify=False) as h, \
                mock.patch.object(dns.query, 'udp_with_fallback', return_value=(response, False)):
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(['mailgun.org'], h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual(['spf.mail.spiderfoot.net'], h.data('INTERNET_NAME'))

    def test_handleEvent_dns_failure_emits_nothing(self):
        with self.harness('spiderfoot.net') as h, \
                mock.patch.object(dns.query, 'udp_with_fallback', side_effect=dns.exception.Timeout()):
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))

    def test_handleEvent_no_records(self):
        with self.harness('spiderfoot.net') as h, mock.patch.object(dns.query, 'udp_with_fallback', fake_udp([])):
            self.assertEqual([], h.run('INTERNET_NAME', 'nothing-here.spiderfoot.net'))

    def test_handleEvent_skips_duplicates(self):
        calls = []
        with self.harness('spiderfoot.net') as h, mock.patch.object(dns.query, 'udp_with_fallback', fake_udp(calls)):
            load_dns(h)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            n = len(h.emitted())
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertEqual(n, len(h.emitted()))
            self.assertEqual(4, len(calls))
