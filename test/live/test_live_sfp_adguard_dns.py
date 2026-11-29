import unittest

from modules.sfp_adguard_dns import sfp_adguard_dns
from sflib import SpiderFoot


class TestLiveAdGuardDns(unittest.TestCase):
    """AdGuard DNS public resolvers, as queried by sfp_adguard_dns.

    The module recognises a block by the substitute address in the answer:
    0.0.0.0 for ad and tracker domains, 94.140.14.33 for the security block
    page and 94.140.14.35 for the family (adult content) block page.
    """

    def module(self):
        module = sfp_adguard_dns()
        module.setup(SpiderFoot({'_debug': False, '__logging': False}), dict())
        return module

    def answers(self, res):
        return SpiderFoot({}).normalizeDNS(res)

    def test_default_servers_null_route_ad_domains(self):
        self.assertEqual(['0.0.0.0'], self.answers(self.module().queryDefaultDNS('doubleclick.net')))

    def test_default_servers_send_malware_to_security_block_page(self):
        self.assertEqual(['94.140.14.33'], self.answers(self.module().queryDefaultDNS('malware.wicar.org')))

    def test_family_servers_send_adult_content_to_family_block_page(self):
        module = self.module()
        self.assertEqual(['94.140.14.35'], self.answers(module.queryFamilyDNS('pornhub.com')))
        self.assertFalse(module.isBlocked(self.answers(module.queryDefaultDNS('pornhub.com'))))

    def test_family_servers_apply_default_filter_answers_too(self):
        # The module relies on this when the default servers do not answer.
        module = self.module()
        self.assertEqual(['0.0.0.0'], self.answers(module.queryFamilyDNS('doubleclick.net')))
        self.assertEqual(['94.140.14.33'], self.answers(module.queryFamilyDNS('malware.wicar.org')))

    def test_unfiltered_host_resolves_normally(self):
        module = self.module()
        answers = self.answers(module.queryDefaultDNS('example.com'))
        self.assertTrue(answers)
        self.assertFalse(module.isBlocked(answers))
