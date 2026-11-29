import unittest

from modules.sfp_cloudflaredns import sfp_cloudflaredns
from sflib import SpiderFoot


class TestLiveCloudflaredns(unittest.TestCase):
    """1.1.1.1 for Families resolvers, as queried by sfp_cloudflaredns.

    Blocked hosts resolve to 0.0.0.0. The *.testcategory.com names are the
    test domains Cloudflare documents for checking the filters.
    """

    def module(self):
        module = sfp_cloudflaredns()
        module.setup(SpiderFoot({'_debug': False, '__logging': False}), dict())
        return module

    def answers(self, res):
        return SpiderFoot({}).normalizeDNS(res)

    def test_malware_servers_block_malware_test_domain(self):
        self.assertEqual(['0.0.0.0'], self.answers(self.module().queryMalwareDNS('malware.testcategory.com')))

    def test_family_servers_block_adult_test_domain_that_malware_servers_allow(self):
        module = self.module()
        self.assertEqual(['0.0.0.0'], self.answers(module.queryFamilyDNS('nudity.testcategory.com')))
        allowed = self.answers(module.queryMalwareDNS('nudity.testcategory.com'))
        self.assertTrue(allowed)
        self.assertNotIn('0.0.0.0', allowed)

    def test_unfiltered_host_resolves_normally(self):
        answers = self.answers(self.module().queryFamilyDNS('example.com'))
        self.assertTrue(answers)
        self.assertNotIn('0.0.0.0', answers)
