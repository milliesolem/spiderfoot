"""Live check for sfp_dnsbrute.

The module trusts SpiderFoot.resolveHost/resolveHost6 for each candidate name
and skips a domain whose random sub-domain resolves (wildcard DNS). These
checks pin both against python.org, which has many common sub-domains and no
wildcard record.
"""

import random
import unittest

from sflib import SpiderFoot


class TestLiveDnsBrute(unittest.TestCase):

    def setUp(self):
        self.sf = SpiderFoot({'_debug': False, '_dnsserver': '', '__logging': False})

    def test_common_subdomain_resolves(self):
        self.assertTrue(self.sf.resolveHost('www.python.org') or self.sf.resolveHost6('www.python.org'))
        self.assertTrue(self.sf.resolveHost('docs.python.org'))

    def test_random_subdomain_does_not_resolve(self):
        name = f"sfprobe{random.SystemRandom().randint(0, 99999999)}"
        self.assertEqual([], self.sf.resolveHost(f"{name}.python.org"))
        self.assertFalse(self.sf.checkDnsWildcard('python.org'))
