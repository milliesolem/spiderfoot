import unittest

from test.live.conftest import live_fetch


class TestLiveHarness(unittest.TestCase):

    def test_live_fetch_reaches_the_internet(self):
        res = live_fetch('https://www.example.com/')
        self.assertEqual('200', res['code'])
