import unittest

from modules.sfp_cleanbrowsing import sfp_cleanbrowsing
from sflib import SpiderFoot


class TestLiveCleanbrowsing(unittest.TestCase):
    """CleanBrowsing filter resolvers, as queried by sfp_cleanbrowsing.

    query() returns True for a normal answer and False for a block (an
    NXDOMAIN with an SOA record for the blocked name, or the 185.228.168.254
    block page on the Adult secondary). A real NXDOMAIN, which carries the SOA
    of the enclosing zone, gives None.
    examplemalwaredomain.com is Cisco's public security test domain.
    """

    def module(self):
        module = sfp_cleanbrowsing()
        module.setup(SpiderFoot({'_debug': False, '__logging': False}), dict())
        return module

    def test_security_filter_blocks_malware_test_domain(self):
        self.assertIs(False, self.module().querySecurityDNS('examplemalwaredomain.com'))

    def test_adult_filter_blocks_adult_content_only(self):
        module = self.module()
        self.assertIs(True, module.querySecurityDNS('pornhub.com'))
        self.assertIs(False, module.queryAdultDNS('pornhub.com'))

    def test_adult_secondary_answers_with_block_page(self):
        module = self.module()
        self.assertIs(False, module.query(['185.228.169.11'], 'pornhub.com'))
        self.assertIn('185.228.168.254', module.blockAddresses)

    def test_family_filter_blocks_mixed_content_sites(self):
        module = self.module()
        self.assertIs(True, module.queryAdultDNS('reddit.com'))
        self.assertIs(False, module.queryFamilyDNS('reddit.com'))

    def test_name_missing_from_public_dns_is_not_a_block(self):
        module = self.module()
        self.assertIsNone(module.querySecurityDNS('sf-live-check-nonexistent.spiderfoot.net'))
        self.assertIsNone(module.queryFamilyDNS('sf-live-check-nonexistent.spiderfoot.net'))

    def test_unfiltered_host_resolves_on_every_filter(self):
        module = self.module()
        self.assertIs(True, module.querySecurityDNS('example.com'))
        self.assertIs(True, module.queryAdultDNS('example.com'))
        self.assertIs(True, module.queryFamilyDNS('example.com'))
