import unittest

from modules.sfp_dns_for_family import sfp_dns_for_family
from sflib import SpiderFoot


class TestLiveDnsForFamily(unittest.TestCase):
    """DNS for Family servers, as queried by sfp_dns_for_family.

    Blocked hosts resolve to 0.0.0.0.
    """

    def module(self):
        module = sfp_dns_for_family()
        module.setup(SpiderFoot({'_debug': False, '__logging': False}), dict())
        return module

    def answers(self, res):
        return SpiderFoot({}).normalizeDNS(res)

    def test_adult_site_resolves_to_null_address(self):
        self.assertEqual(['0.0.0.0'], self.answers(self.module().queryAddr('pornhub.com')))

    def test_unfiltered_host_resolves_normally(self):
        module = self.module()
        answers = self.answers(module.queryAddr('example.com'))
        self.assertTrue(answers)
        self.assertFalse(set(answers) & set(module.blockAddresses))
