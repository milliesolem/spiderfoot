import unittest

from modules.sfp_digitaloceanspace import sfp_digitaloceanspace
from test.live.conftest import live_fetch

MISSING = 'zzqxnonexist8812abc'


class TestLiveDigitaloceanspace(unittest.TestCase):
    """Spaces region endpoints still answer the way sfp_digitaloceanspace.parseListing reads them."""

    def test_every_default_region_answers_no_such_bucket_for_unknown_names(self):
        for endpoint in sfp_digitaloceanspace.opts['endpoints'].split(','):
            res = live_fetch(f'https://{MISSING}.{endpoint}')
            self.assertEqual('404', res['code'], endpoint)
            self.assertIn('NoSuchBucket', res['content'], endpoint)

    def test_private_space_is_access_denied(self):
        res = live_fetch('https://digitalocean.sfo3.digitaloceanspaces.com')
        self.assertEqual('403', res['code'])
        self.assertIn('AccessDenied', res['content'])
