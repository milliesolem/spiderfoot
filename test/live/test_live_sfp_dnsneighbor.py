"""Live check for sfp_dnsneighbor.

The module reverse-resolves the addresses next to an IP with
SpiderFoot.resolveIP. Cloudflare's resolver block keeps PTR records on
1.1.1.1-1.1.1.3.
"""

import unittest

from sflib import SpiderFoot


class TestLiveDnsNeighbor(unittest.TestCase):

    def test_neighbour_ptr_records(self):
        sf = SpiderFoot({'_debug': False, '_dnsserver': '', '__logging': False})
        self.assertIn('security.cloudflare-dns.com', sf.resolveIP('1.1.1.2'))
        self.assertIn('family.cloudflare-dns.com', sf.resolveIP('1.1.1.3'))
        self.assertEqual([], sf.resolveIP('1.1.1.9'))
