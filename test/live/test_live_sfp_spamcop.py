import unittest

from modules.sfp_spamcop import sfp_spamcop
from sflib import SpiderFoot


class TestLiveSpamcop(unittest.TestCase):
    """bl.spamcop.net, as queried by sfp_spamcop.queryAddr().

    Listed addresses, such as the 127.0.0.2 test point, answer 127.0.0.2.
    """

    def module(self):
        module = sfp_spamcop()
        module.setup(SpiderFoot({'_debug': False, '__logging': False}), dict())
        return module

    def test_test_point_is_listed(self):
        self.assertIn('127.0.0.2', self.module().queryAddr('127.0.0.2'))

    def test_unlisted_address_has_no_answer(self):
        self.assertEqual([], self.module().queryAddr('127.0.0.1'))
