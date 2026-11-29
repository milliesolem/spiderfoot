import json
import unittest
import urllib.parse

from test.live.conftest import live_fetch, live_key

REST = 'https://www.flickr.com/services/rest/?'


class TestLiveFlickr(unittest.TestCase):
    """The documented Flickr REST endpoint sfp_flickr calls still answers as parsed."""

    def test_missing_key_is_reported_as_error_100(self):
        res = live_fetch(REST + 'method=flickr.photos.search&text=spiderfoot&format=json&nojsoncallback=1')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('fail', data.get('stat'))
        # sfp_flickr sets errorState on code 100 (invalid key)
        self.assertEqual(100, data.get('code'))

    def test_photos_search_shape(self):
        key = live_key('FLICKR')
        params = urllib.parse.urlencode({
            'method': 'flickr.photos.search', 'api_key': key, 'text': 'flickr.com',
            'sort': 'relevance', 'content_type': '7', 'extras': 'description,owner_name,path_alias',
            'per_page': '10', 'page': '1', 'format': 'json', 'nojsoncallback': '1',
        })
        res = live_fetch(REST + params)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('ok', data.get('stat'))
        photos = data['photos']
        self.assertIn('pages', photos)
        self.assertIsInstance(photos['photo'], list)
        self.assertTrue(photos['photo'])
        self.assertIn('_content', photos['photo'][0]['description'])
