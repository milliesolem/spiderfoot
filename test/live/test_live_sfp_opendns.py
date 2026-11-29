import unittest

from modules.sfp_opendns import sfp_opendns
from sflib import SpiderFoot
from test.live.conftest import live_fetch


class TestLiveOpendns(unittest.TestCase):
    """OpenDNS FamilyShield, as queried by sfp_opendns.

    Blocked hosts resolve to one of the Cisco Umbrella block page addresses
    the module maps to a category. internetbadguys.com is Cisco's phishing
    test domain.
    """

    def module(self):
        module = sfp_opendns()
        module.setup(SpiderFoot({'_debug': False, '__logging': False}), dict())
        return module

    def answers(self, res):
        return SpiderFoot({}).normalizeDNS(res)

    def test_adult_site_resolves_to_content_category_block_page(self):
        self.assertEqual(['146.112.61.106'], self.answers(self.module().queryAddr('pornhub.com')))

    def test_phishing_test_domain_resolves_to_phishing_block_page(self):
        self.assertEqual(['146.112.61.108'], self.answers(self.module().queryAddr('internetbadguys.com')))

    def test_unfiltered_host_resolves_normally(self):
        module = self.module()
        answers = self.answers(module.queryAddr('example.com'))
        self.assertTrue(answers)
        self.assertFalse(set(answers) & set(module.checks))

    def test_block_page_addresses_are_still_documented(self):
        res = live_fetch('https://docs.umbrella.com/deployment-umbrella/docs/block-page-ip-addresses')
        self.assertEqual('200', res['code'])
        for addr in ['146.112.61.104', '146.112.61.105', '146.112.61.106', '146.112.61.107',
                     '146.112.61.108', '146.112.61.110']:
            self.assertIn(addr, res['content'])
