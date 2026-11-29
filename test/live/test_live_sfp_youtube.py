# Live drift checks for sfp_youtube (run with SF_LIVE=1). Started from the research drafts verified on
# 2026-11-29 from Hetzner FI. test_data_api_for_handle needs an operator key in SF_KEY_YOUTUBE; it also pins
# the channels.list success fields the module reads, which no offline fixture covers yet.
import json
import unittest
import urllib.parse
import xml.etree.ElementTree as ET

from test.live.conftest import live_fetch, live_key

NS = {'a': 'http://www.w3.org/2005/Atom', 'yt': 'http://www.youtube.com/xml/schemas/2015',
      'media': 'http://search.yahoo.com/mrss/'}
API = 'https://www.googleapis.com/youtube/v3/channels?part=snippet,statistics,brandingSettings&forHandle=%40YouTube'


class TestLiveYouTube(unittest.TestCase):

    def test_channel_rss(self):
        res = live_fetch('https://www.youtube.com/feeds/videos.xml?channel_id=UCBR8-60-B28hp2BmDPdntcQ')
        self.assertEqual('200', res['code'])
        self.assertNotEqual('consent.youtube.com', urllib.parse.urlparse(res['realurl']).hostname)
        root = ET.fromstring(res['content'].encode('utf-8'))
        self.assertEqual('YouTube', root.findtext('a:title', namespaces=NS))
        self.assertEqual('https://www.youtube.com/channel/UCBR8-60-B28hp2BmDPdntcQ',
                         root.find("a:link[@rel='alternate']", NS).get('href'))
        entry = root.find('a:entry', NS)
        self.assertTrue(entry.findtext('yt:videoId', namespaces=NS))
        self.assertTrue(entry.findtext('yt:channelId', namespaces=NS).startswith('UC'))
        self.assertTrue(entry.findtext('a:published', namespaces=NS))
        self.assertIsNotNone(entry.find('media:group/media:community/media:statistics', NS).get('views'))

    def test_legacy_user_rss(self):
        res = live_fetch('https://www.youtube.com/feeds/videos.xml?user=YouTube')
        self.assertEqual('200', res['code'])
        self.assertIn('UCBR8-60-B28hp2BmDPdntcQ', res['content'])

    def test_missing_channel_and_user_rss(self):
        self.assertEqual('404', live_fetch('https://www.youtube.com/feeds/videos.xml?channel_id=UCsfzq9x7kq2noexist00000')['code'])
        self.assertEqual('404', live_fetch('https://www.youtube.com/feeds/videos.xml?user=sfzq9x7kq2noexist')['code'])

    def test_oembed(self):
        res = live_fetch('https://www.youtube.com/oembed?url=https://www.youtube.com/watch?v=jNQXAC9IVRw&format=json')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('https://www.youtube.com/@jawed', data['author_url'])
        self.assertIn('title', data)
        self.assertIn('author_name', data)
        bad = live_fetch('https://www.youtube.com/oembed?url=https://www.youtube.com/watch?v=AAAAAAAAAAA&format=json')
        self.assertEqual('404', bad['code'])

    def test_data_api_rejects_a_bad_key_sent_in_the_header(self):
        res = live_fetch(API, headers={'X-Goog-Api-Key': 'AIzaSyInvalidKeyForSpiderFootTest000000'})
        self.assertEqual('400', res['code'])
        reasons = [d.get('reason') for d in json.loads(res['content'])['error']['details']]
        self.assertIn('API_KEY_INVALID', reasons)

    def test_data_api_for_handle(self):
        key = live_key('youtube')
        res = live_fetch(API, headers={'X-Goog-Api-Key': key})
        self.assertEqual('200', res['code'])
        item = json.loads(res['content'])['items'][0]
        self.assertEqual('UCBR8-60-B28hp2BmDPdntcQ', item['id'])
        for field in ('title', 'description', 'customUrl', 'publishedAt'):
            self.assertIn(field, item['snippet'])
        self.assertEqual('@youtube', item['snippet']['customUrl'].lower())
        for field in ('viewCount', 'videoCount'):
            self.assertIn(field, item['statistics'])
        self.assertTrue('subscriberCount' in item['statistics'] or item['statistics'].get('hiddenSubscriberCount'))
