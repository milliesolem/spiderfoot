"""Live check for sfp_dnsraw.

The module sends one query per type with dns.query.udp_with_fallback() and
reads the answer RRsets: MX .exchange, NS/CNAME .target and TXT .strings.
example.com keeps a null MX and "v=spf1 -all"; github.com's SPF record is
long enough to be split over several character-strings.
"""

import unittest

import dns.message
import dns.query
import dns.rdatatype
import dns.resolver


class TestLiveDnsRaw(unittest.TestCase):

    def query(self, name, rdtype):
        ns = dns.resolver.get_default_resolver().nameservers[0]
        res, _ = dns.query.udp_with_fallback(dns.message.make_query(name, rdtype), ns, timeout=30)
        return res

    def test_null_mx(self):
        res = self.query('example.com', 'MX')
        mx = [r for rrset in res.answer if rrset.rdtype == dns.rdatatype.MX for r in rrset]
        self.assertEqual(['.'], [r.exchange.to_text() for r in mx])

    def test_ns_targets(self):
        res = self.query('example.com', 'NS')
        targets = [r.target.to_text() for rrset in res.answer for r in rrset]
        self.assertTrue(targets)
        self.assertTrue(all(t.endswith('.') for t in targets))

    def test_txt_strings_and_spf(self):
        res = self.query('example.com', 'TXT')
        values = [b''.join(r.strings).decode() for rrset in res.answer for r in rrset]
        self.assertIn('v=spf1 -all', values)

    def test_long_spf_is_joined_from_strings(self):
        res = self.query('github.com', 'TXT')
        spf = [r for rrset in res.answer for r in rrset if b''.join(r.strings).startswith(b'v=spf1')]
        self.assertEqual(1, len(spf))
        self.assertTrue(b''.join(spf[0].strings).rstrip().endswith(b'all'))
