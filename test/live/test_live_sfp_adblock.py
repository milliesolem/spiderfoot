import unittest

import adblockparser

from test.live.conftest import live_fetch

EASYLIST = 'https://easylist-downloads.adblockplus.org/easylist.txt'


class TestLiveAdblock(unittest.TestCase):
    """EasyList is still served in the Adblock Plus format sfp_adblock parses."""

    def test_easylist_is_served_and_parses(self):
        res = live_fetch(EASYLIST, timeout=30)
        self.assertEqual('200', res['code'])
        lines = res['content'].splitlines()
        self.assertTrue(lines[0].startswith('[Adblock Plus'))
        self.assertIn('! Title: EasyList', lines[:10])
        self.assertGreater(len(lines), 10000)
        # Rules the offline fixture was cut from
        for rule in ('||pagead2.googlesyndication.com^', '||googletagservices.com^'):
            self.assertIn(rule, lines)

        rules = adblockparser.AdblockRules(lines)
        self.assertTrue(rules.should_block('https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js',
                                           {'third-party': True, 'script': True}))
        self.assertFalse(rules.should_block('https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js',
                                            {'third-party': True, 'script': True}))
