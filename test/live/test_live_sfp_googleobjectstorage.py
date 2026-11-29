import unittest

from test.live.conftest import live_fetch


class TestLiveGoogleobjectstorage(unittest.TestCase):
    """GCS XML API bucket roots still answer the way sfp_googleobjectstorage.parseListing reads them."""

    def test_public_bucket_lists_keys(self):
        # Google's public Landsat dataset.
        res = live_fetch('https://gcp-public-data-landsat.storage.googleapis.com')
        self.assertEqual('200', res['code'])
        self.assertIn('<ListBucketResult', res['content'])
        self.assertIn('<Key>', res['content'])

    def test_path_style_listing(self):
        res = live_fetch('https://storage.googleapis.com/gcp-public-data-landsat')
        self.assertEqual('200', res['code'])
        self.assertIn('<ListBucketResult', res['content'])

    def test_private_bucket_is_access_denied(self):
        res = live_fetch('https://test.storage.googleapis.com')
        self.assertEqual('403', res['code'])
        self.assertIn('AccessDenied', res['content'])

    def test_missing_bucket_is_no_such_bucket(self):
        res = live_fetch('https://zzqxnonexist8812abc.storage.googleapis.com')
        self.assertEqual('404', res['code'])
        self.assertIn('NoSuchBucket', res['content'])
