"""Live check for sfp_dnsresolve.

The module relies on SpiderFoot.resolveHost/resolveHost6/resolveIP. These
checks pin forward and reverse answers of well-known public resolvers.
"""

import unittest

from sflib import SpiderFoot


class TestLiveDnsResolve(unittest.TestCase):

    def setUp(self):
        self.sf = SpiderFoot({'_debug': False, '_dnsserver': '', '__logging': False})

    def test_forward_resolution(self):
        self.assertIn('8.8.8.8', self.sf.resolveHost('dns.google'))
        self.assertIn('2001:4860:4860::8888', self.sf.resolveHost6('dns.google'))

    def test_reverse_resolution(self):
        self.assertIn('dns.google', self.sf.resolveIP('8.8.8.8'))
        self.assertIn('one.one.one.one', self.sf.resolveIP('1.1.1.1'))

    def test_unresolvable_name(self):
        self.assertEqual([], self.sf.resolveHost('sfprobe-does-not-exist.example.com'))
