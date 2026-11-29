import unittest

from modules.sfp_torch import TORCH_URL
from sflib import SpiderFoot
from test.live.conftest import live_fetch


class TestLiveTorch(unittest.TestCase):
    """TORCH can only be searched over Tor; check the address it publishes on the clear web."""

    def test_published_onion_address_is_the_one_the_module_uses(self):
        res = live_fetch('https://torchsearch.wordpress.com/')
        self.assertEqual('200', res['code'])
        self.assertIn(SpiderFoot({}).urlFQDN(TORCH_URL), res['content'])
