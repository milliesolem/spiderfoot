"""Live check for sfp_similar.

The module resolves typo permutations of the target's keyword with
SpiderFoot.resolveHost/resolveHost6. Google holds several of its own typo
domains, which makes them stable inputs.
"""

import unittest

from modules.sfp_similar import sfp_similar
from sflib import SpiderFoot


class TestLiveSimilar(unittest.TestCase):

    def test_typo_domains_resolve(self):
        sf = SpiderFoot({'_debug': False, '_dnsserver': '', '__logging': False})
        perms = sfp_similar.permutations('google')
        for typo in ('gooogle', 'gogle', 'googel'):
            self.assertIn(typo, perms)
            self.assertTrue(sf.resolveHost(f'{typo}.com') or sf.resolveHost6(f'{typo}.com'), typo)
        self.assertFalse(sf.checkDnsWildcard('com'))
