import csv
import unittest

from test.live.conftest import live_fetch

FEED = 'https://data.phishtank.com/data/online-valid.csv'
HEADER = ['phish_id', 'url', 'phish_detail_url', 'submission_time', 'verified', 'verification_time', 'online', 'target']


class TestLivePhishtank(unittest.TestCase):
    """PhishTank still serves the verified-online CSV (via a CDN redirect) with the columns sfp_phishtank reads.

    Keyless downloads are limited to a few a day, so this check fetches the file once.
    """

    def test_online_valid_csv_shape(self):
        res = live_fetch(FEED, useragent='SpiderFoot', timeout=60)
        if res['code'] == '429':
            self.skipTest('PhishTank download limit for this IP is used up')
        self.assertEqual('200', res['code'])
        rows = list(csv.reader(res['content'].splitlines()))
        self.assertEqual(HEADER, rows[0])
        self.assertGreater(len(rows), 1000)
        self.assertTrue(rows[1][0].isdigit())
        self.assertTrue(rows[1][1].startswith('http'))
