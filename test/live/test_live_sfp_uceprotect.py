import unittest

from modules.sfp_uceprotect import sfp_uceprotect
from sflib import SpiderFoot


class TestLiveUceprotect(unittest.TestCase):
    """dnsbl-1/dnsbl-2.uceprotect.net, as queried by sfp_uceprotect.

    Listed addresses, such as the 127.0.0.2 test record, answer 127.0.0.2.
    """

    def module(self):
        module = sfp_uceprotect()
        module.setup(SpiderFoot({'_debug': False, '__logging': False}), dict())
        return module

    def test_test_record_is_listed_on_both_levels(self):
        module = self.module()
        self.assertTrue(module.isListed(module.queryDnsblLevel1('127.0.0.2')))
        self.assertTrue(module.isListed(module.queryDnsblLevel2('127.0.0.2')))

    def test_unlisted_address_is_not_listed(self):
        module = self.module()
        self.assertFalse(module.isListed(module.queryDnsblLevel1('127.0.0.1')))
        self.assertFalse(module.isListed(module.queryDnsblLevel2('127.0.0.1')))
