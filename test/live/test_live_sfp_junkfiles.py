"""Live check for sfp_junkfiles.

The module sends HEAD requests for candidate junk files and trusts a 200 only
when the same server answers 404 for a random sibling, with fetchUrl's
realurl equal to the requested URL (no redirect). These checks pin that
behaviour of fetchUrl(headOnly=True) against stable public servers.
"""

import random
import unittest

from test.live.conftest import live_fetch


class TestLiveJunkfiles(unittest.TestCase):

    def test_missing_file_head_returns_404_without_redirect(self):
        url = f"https://www.example.com/index.php.bak{random.SystemRandom().randint(0, 99999999)}"
        res = live_fetch(url, headOnly=True, verify=False)
        self.assertEqual('404', res['code'])
        self.assertEqual(url, res['realurl'])

    def test_existing_file_head_returns_200_without_redirect(self):
        url = 'https://www.python.org/robots.txt'
        res = live_fetch(url, headOnly=True, verify=False)
        self.assertEqual('200', res['code'])
        self.assertEqual(url, res['realurl'])
