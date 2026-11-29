import unittest

import dns.resolver

from modules.sfp_abusix import sfp_abusix
from sflib import SpiderFoot
from test.live.conftest import live_key


class TestLiveAbusix(unittest.TestCase):
    """Abusix Mail Intelligence zones, as queried by sfp_abusix.query().

    Without a key only the zone delegations can be checked: lookups with an
    unknown key answer SERVFAIL. With SF_KEY_ABUSIX the documented test
    points are looked up (127.0.0.2 in "combined", *.test in "dblack").
    """

    def module(self, key):
        module = sfp_abusix()
        module.setup(SpiderFoot({'_debug': False, '__logging': False}), {'api_key': key})
        return module

    def test_zones_are_delegated(self):
        for zone in ['combined.mail.abusix.zone', 'dblack.mail.abusix.zone']:
            self.assertTrue(list(dns.resolver.resolve(zone, 'NS')), zone)

    def test_ip_test_point_with_key(self):
        module = self.module(live_key('ABUSIX'))
        self.assertTrue(module.checkKey())
        answers = [r for r in module.query('127.0.0.2') if 'abusix' not in r]
        self.assertIn('127.0.0.2', answers)
        for answer in answers:
            self.assertIn(answer, sfp_abusix.checks)

    def test_domain_test_point_with_key(self):
        module = self.module(live_key('ABUSIX'))
        answers = [r for r in module.query('spiderfoot.test') if 'abusix' not in r]
        self.assertTrue(set(answers) & {'127.0.1.1', '127.0.1.2', '127.0.1.3'}, answers)
        for answer in answers:
            self.assertIn(answer, sfp_abusix.checks)
