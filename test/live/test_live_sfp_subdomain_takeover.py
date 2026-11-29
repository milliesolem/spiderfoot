import json
import unittest

from modules.sfp_subdomain_takeover import FINGERPRINTS_URL
from test.live.conftest import live_fetch


class TestLiveSubdomainTakeover(unittest.TestCase):
    """subjack's fingerprint list, and one fingerprint it carries, are still served."""

    def test_fingerprint_list_shape(self):
        res = live_fetch(FINGERPRINTS_URL)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIsInstance(data, list)
        self.assertGreater(len(data), 20)
        for entry in data:
            self.assertIsInstance(entry['service'], str)
            self.assertIsInstance(entry['cname'], list)
            self.assertIsInstance(entry['fingerprint'], list)
            self.assertIsInstance(entry['nxdomain'], bool)
        self.assertIn('github', [e['service'] for e in data])

    def test_unclaimed_github_pages_still_matches_its_fingerprint(self):
        data = json.loads(live_fetch(FINGERPRINTS_URL)['content'])
        github = next(e for e in data if e['service'] == 'github')
        res = live_fetch('https://zzqxnonexist8812abc.github.io/')
        self.assertEqual('404', res['code'])
        self.assertTrue(any(f in res['content'] for f in github['fingerprint']))
