import re
import unittest

from test.live.conftest import live_fetch


class TestLiveMyspace(unittest.TestCase):
    """myspace.com still serves the markup sfp_myspace scrapes."""

    def test_profile_location_marker(self):
        res = live_fetch('https://myspace.com/tom')
        self.assertEqual('200', res['code'])
        self.assertRegex(res['content'], r'<div class="location_[^"]+" data-display-text="(.+?)"')

    def test_people_search_result_marker(self):
        res = live_fetch('https://myspace.com/search/people?q=tom')
        self.assertEqual('200', res['code'])
        profiles = re.findall(r'<a href="/[a-zA-Z0-9_]+">[^<]+</a></h6>', res['content'])
        self.assertTrue(profiles, 'no people results found in search markup')
