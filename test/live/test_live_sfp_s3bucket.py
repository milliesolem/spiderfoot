import unittest

from modules.sfp_s3bucket import sfp_s3bucket
from test.live.conftest import live_fetch

# NOAA's GHCN dataset, a long-lived public bucket of the AWS Open Data programme.
OPEN = 'noaa-ghcn-pds'
MISSING = 'zzqxnonexist8812abc'


class TestLiveS3bucket(unittest.TestCase):
    """Anonymous bucket root GETs still answer the way sfp_s3bucket.parseListing reads them."""

    def test_public_bucket_lists_keys(self):
        res = live_fetch(f'https://{OPEN}.s3.amazonaws.com')
        self.assertEqual('200', res['code'])
        self.assertIn('<ListBucketResult', res['content'])
        self.assertIn('<Key>', res['content'])

    def test_missing_bucket_is_no_such_bucket(self):
        res = live_fetch(f'https://{MISSING}.s3.amazonaws.com')
        self.assertEqual('404', res['code'])
        self.assertIn('NoSuchBucket', res['content'])

    def test_bucket_in_another_region_is_a_permanent_redirect(self):
        res = live_fetch(f'https://{OPEN}.s3-us-west-1.amazonaws.com')
        self.assertEqual('301', res['code'])
        self.assertIn('PermanentRedirect', res['content'])

    def test_every_default_endpoint_still_answers(self):
        for endpoint in sfp_s3bucket.opts['endpoints'].split(','):
            res = live_fetch(f'https://{OPEN}.{endpoint}')
            self.assertIn(res['code'], ['200', '301'], endpoint)
            self.assertTrue(res['content'] and ('<ListBucketResult' in res['content'] or 'PermanentRedirect' in res['content']),
                            endpoint)
