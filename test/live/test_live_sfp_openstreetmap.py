import json
import time
import unittest
import urllib.parse

from test.live.conftest import live_fetch

API = 'https://nominatim.openstreetmap.org/search?'


class TestLiveOpenStreetMap(unittest.TestCase):
    """The Nominatim search endpoint sfp_openstreetmap calls still answers as parsed."""

    def tearDown(self):
        # Usage policy: at most one request per second
        time.sleep(1)

    def search(self, q):
        # The module identifies itself as 'SpiderFoot', as the usage policy requires
        return live_fetch(API + urllib.parse.urlencode({'q': q, 'format': 'json', 'polygon': '0',
                                                        'addressdetails': '0'}), useragent='SpiderFoot')

    def test_search_shape(self):
        res = self.search('Galata Kulesi, Beyoğlu, İstanbul')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIsInstance(data, list)
        self.assertTrue(data)
        self.assertAlmostEqual(41.0256, float(data[0]['lat']), places=2)
        self.assertAlmostEqual(28.9742, float(data[0]['lon']), places=2)

    def test_no_match_is_empty_list(self):
        res = self.search('zzqqxxnonexistentplace12345')
        self.assertEqual('200', res['code'])
        self.assertEqual([], json.loads(res['content']))
