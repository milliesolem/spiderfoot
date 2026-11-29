import json
import unittest

from test.live.conftest import live_fetch


class TestLiveAppleItunes(unittest.TestCase):
    """The iTunes Search API still answers the query sfp_apple_itunes sends."""

    def test_software_search_returns_bundle_ids(self):
        res = live_fetch(
            'https://itunes.apple.com/search?media=software'
            '&entity=software%2CiPadSoftware%2CsoftwareDeveloper&limit=100&term=com.google'
        )
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIsInstance(data.get('results'), list)
        apps = [r for r in data['results'] if str(r.get('bundleId', '')).lower().startswith('com.google.')]
        self.assertTrue(apps, 'no com.google.* bundles returned')
        for key in ('bundleId', 'trackName', 'version', 'trackViewUrl'):
            self.assertTrue(apps[0].get(key), f'{key} missing from result')
        self.assertTrue(any(app.get('sellerUrl') for app in apps), 'no sellerUrl in any com.google.* result')
