import unittest

from test.live.conftest import live_fetch


class TestLiveTalosintel(unittest.TestCase):
    """snort.org IP block list download, as consumed by sfp_talosintel.

    Since 2024-09-26 the download redirects to a terms page that must be
    accepted in a browser. sfp_talosintel detects that page and stops with an
    error. If this test starts failing because the plain text list is served
    again, the gate is gone and the module works unattended once more.
    """

    def test_download_is_gated_behind_terms_page(self):
        res = live_fetch('https://snort.org/downloads/ip-block-list')
        self.assertEqual('200', res['code'])
        self.assertIn('/ip-block-list/terms', res['realurl'])
        self.assertIn('Testing IP Block List Terms and Conditions', res['content'])
        self.assertIn('/downloads/ip-block-list/accept-terms', res['content'])
