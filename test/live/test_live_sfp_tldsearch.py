"""Live check for sfp_tldsearch.

The module walks the Public Suffix List (the _internettlds option, fetched
from publicsuffix.org) and resolves <keyword>.<tld> with
SpiderFoot.resolveHost, skipping TLDs whose random names resolve.
"""

import random
import unittest

from sflib import SpiderFoot
from test.live.conftest import live_fetch


class TestLiveTldSearch(unittest.TestCase):

    def test_public_suffix_list(self):
        res = live_fetch('https://publicsuffix.org/list/effective_tld_names.dat')
        self.assertEqual('200', res['code'])
        self.assertIn('===BEGIN ICANN DOMAINS===', res['content'])
        self.assertIn('\ncom\n', res['content'])

    def test_keyword_on_other_tld_resolves(self):
        sf = SpiderFoot({'_debug': False, '_dnsserver': '', '__logging': False})
        self.assertTrue(sf.resolveHost('python.org'))
        name = f"sfprobe{random.SystemRandom().randint(0, 99999999)}"
        self.assertEqual([], sf.resolveHost(f"{name}.org"))
        self.assertFalse(sf.checkDnsWildcard('org'))
