import unittest

from test.live.conftest import live_fetch


class TestLiveSkymem(unittest.TestCase):
    """https://www.skymem.info/srch?q=<domain>, as parsed by sfp_skymem.

    The module handles two answers: a results page (e-mail links plus the
    /domain/<id>?p=N "More emails" link) or Cloudflare's managed challenge
    (HTTP 403, cf-mitigated: challenge), which stops the module for the scan.
    On 2026-11-29 every automated client got the challenge. Anything else
    means the site changed.
    """

    def test_site_is_up(self):
        res = live_fetch('https://www.skymem.info/')
        self.assertEqual('200', res['code'])
        self.assertIn('Skymem', res['content'])
        self.assertIn('/srch?q=', res['content'])

    def test_search_is_results_or_known_challenge(self):
        res = live_fetch('https://www.skymem.info/srch?q=example.com')
        if res['code'] == '200':
            self.assertRegex(res['content'], r'<a href="/srch\?q=[^"]+@[^"]+">')
        else:
            self.assertEqual('403', res['code'])
            self.assertEqual('challenge', res['headers'].get('cf-mitigated'))
            self.assertIn('<title>Just a moment...</title>', res['content'])
