import unittest

from test.live.conftest import live_fetch


class TestLiveOpenBugBounty(unittest.TestCase):
    """The openbugbounty.org search page sfp_openbugbounty scrapes still serves the parsed markup."""

    def test_search_shape(self):
        res = live_fetch('https://www.openbugbounty.org/search/?search=example.com')
        # On 2026-11-29 every page answered a Cloudflare managed challenge from a datacenter
        # network; the module detects that and stops. The markup can only be checked where
        # the site lets automated clients through.
        if res['code'] == '403' and (res['headers'] or {}).get('cf-mitigated') == 'challenge':
            self.skipTest('openbugbounty.org answered with a Cloudflare challenge from this network')
        self.assertEqual('200', res['code'])
        self.assertIn('class="cell1"', res['content'])
