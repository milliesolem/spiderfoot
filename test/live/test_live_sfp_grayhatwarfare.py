import json
import unittest

from test.live.conftest import live_fetch, live_key

BUCKETS = 'https://buckets.grayhatwarfare.com/api/v2/buckets?keywords=photos&start=0&limit=5'


class TestLiveGrayhatwarfare(unittest.TestCase):
    """The Grayhat Warfare v2 buckets API sfp_grayhatwarfare queries."""

    def test_endpoint_exists_and_requires_a_key(self):
        res = live_fetch(BUCKETS, headers={'Accept': 'application/json'})
        self.assertEqual('401', res['code'])
        self.assertIn('error', json.loads(res['content']))

    def test_buckets_search_shape(self):
        key = live_key('GRAYHATWARFARE')
        res = live_fetch(BUCKETS, headers={'Accept': 'application/json', 'Authorization': f'Bearer {key}'})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIsInstance(data['meta']['results'], int)
        self.assertIsInstance(data['buckets'], list)
        for row in data['buckets']:
            self.assertIn('bucket', row)
            self.assertIn('fileCount', row)
