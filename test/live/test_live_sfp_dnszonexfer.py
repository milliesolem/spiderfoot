"""Live check for sfp_dnszonexfer.

The module runs dns.zone.from_xfr(dns.query.xfr(nameserver_ip, domain)) and
reports the names with A, AAAA or CNAME records. zonetransfer.me is DigiNinja's
public training domain whose name servers allow AXFR on purpose.
"""

import unittest

import dns.exception
import dns.name
import dns.query
import dns.rdatatype
import dns.resolver
import dns.zone


class TestLiveDnsZoneXfer(unittest.TestCase):

    def test_axfr_of_zonetransfer_me(self):
        nsip = dns.resolver.resolve('nsztm1.digi.ninja', 'A', lifetime=10)[0].to_text()
        z = dns.zone.from_xfr(dns.query.xfr(nsip, 'zonetransfer.me', timeout=30))
        self.assertEqual(dns.name.from_text('zonetransfer.me'), z.origin)
        names = {n.to_text() for n, _ttl, r in z.iterate_rdatas() if r.rdtype == dns.rdatatype.A}
        self.assertIn('www', names)

    def test_axfr_refused_elsewhere(self):
        nsip = dns.resolver.resolve('elliott.ns.cloudflare.com', 'A', lifetime=10)[0].to_text()
        # A refusal arrives as a DNS error (TransferError with REFUSED or
        # FORMERR, a timeout) or as a closed or refused TCP connection.
        with self.assertRaises((dns.exception.DNSException, EOFError, OSError)):
            dns.zone.from_xfr(dns.query.xfr(nsip, 'example.com', timeout=30))
