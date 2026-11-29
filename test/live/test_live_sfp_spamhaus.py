import unittest

import dns.resolver

from modules.sfp_spamhaus import sfp_spamhaus
from sflib import SpiderFoot
from test.live.conftest import live_key


class TestLiveSpamhaus(unittest.TestCase):
    """Spamhaus ZEN, as queried by sfp_spamhaus.queryAddr().

    The public mirrors refuse public/open resolvers, so the zone data is
    checked on Spamhaus' authoritative servers directly; through the local
    resolver every answer must be a listing or an error code the module
    knows. The 127.0.0.2 test point is on SBL, XBL and PBL.
    """

    def module(self, opts=None):
        module = sfp_spamhaus()
        module.setup(SpiderFoot({'_debug': False, '__logging': False}), dict(opts or {}))
        return module

    def authoritative(self):
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = []
        for ns in dns.resolver.resolve('zen.spamhaus.org', 'NS'):
            resolver.nameservers += [a.to_text() for a in dns.resolver.resolve(ns.target, 'A')]
        resolver.lifetime = 20
        return resolver

    def test_test_point_codes_on_authoritative_servers(self):
        answers = sorted(a.to_text() for a in self.authoritative().resolve('2.0.0.127.zen.spamhaus.org', 'A'))
        self.assertEqual(['127.0.0.10', '127.0.0.2', '127.0.0.4'], answers)
        for answer in answers:
            self.assertIn(answer, sfp_spamhaus.checks)

    def test_drop_test_point_on_authoritative_servers(self):
        answers = sorted(a.to_text() for a in self.authoritative().resolve('9.0.0.127.zen.spamhaus.org', 'A'))
        self.assertIn('127.0.0.9', answers)

    def test_local_resolver_answers_are_understood(self):
        res = self.module().queryAddr('127.0.0.2')
        for answer in [r for r in res if not r.endswith('spamhaus.org')]:
            self.assertTrue(answer in sfp_spamhaus.checks or answer in sfp_spamhaus.errorCodes, answer)

    def test_dqs_key_returns_test_point(self):
        module = self.module({'api_key': live_key('SPAMHAUS_DQS')})
        self.assertTrue(module.checkResolver())
