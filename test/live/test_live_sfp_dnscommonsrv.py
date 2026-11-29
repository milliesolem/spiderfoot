"""Live check for sfp_dnscommonsrv.

The module calls dns.resolver.Resolver().resolve(name, 'SRV', lifetime=10)
and reads each answer's .target; a target of "." means "service not
available". The old query(..., timeout=10) call broke with dnspython 2, which
a check like this would have caught.
"""

import unittest

import dns.resolver


class TestLiveDnsCommonSrv(unittest.TestCase):

    def resolve(self, name):
        return dns.resolver.Resolver().resolve(name, 'SRV', lifetime=10)

    def test_srv_answer_shape(self):
        answers = self.resolve('_imaps._tcp.gmail.com')
        self.assertEqual(993, answers[0].port)
        self.assertEqual('imap.gmail.com.', answers[0].target.to_text())

    def test_null_target(self):
        answers = self.resolve('_imap._tcp.gmail.com')
        self.assertEqual('.', answers[0].target.to_text())

    def test_xmpp_srv(self):
        answers = self.resolve('_xmpp-server._tcp.jabber.org')
        self.assertTrue(answers[0].target.to_text().endswith('jabber.org.'))

    def test_missing_srv_raises(self):
        with self.assertRaises((dns.resolver.NXDOMAIN, dns.resolver.NoAnswer)):
            self.resolve('_sfprobe._tcp.example.com')
