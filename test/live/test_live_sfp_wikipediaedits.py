import json
import unittest

from test.live.conftest import live_fetch


class TestLiveWikipediaEdits(unittest.TestCase):
    """sfp_wikipediaedits reads list=usercontribs: query.usercontribs[].title and .revid."""

    URL = ('https://en.wikipedia.org/w/api.php?action=query&list=usercontribs&ucuser=8.8.8.8'
           '&uclimit=500&ucprop=ids%7Ctitle%7Ctimestamp&format=json&formatversion=2')

    def test_usercontribs_shape(self):
        res = live_fetch(self.URL, useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        contribs = data['query']['usercontribs']
        self.assertTrue(contribs, 'the 2013/2014 edits from 8.8.8.8 should still be listed')
        for contrib in contribs:
            self.assertIsInstance(contrib['title'], str)
            self.assertIsInstance(contrib['revid'], int)
            self.assertEqual('8.8.8.8', contrib['user'])

    def test_invalid_user_returns_error_object(self):
        res = live_fetch(self.URL.replace('ucuser=8.8.8.8', 'ucuser=%5Bbad%5D'), useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        self.assertEqual('baduser', json.loads(res['content'])['error']['code'])
