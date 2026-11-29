import json
import unittest

from test.live.conftest import live_fetch

API = 'https://api.stackexchange.com/2.3'


class TestLiveStackoverflow(unittest.TestCase):
    """sfp_stackoverflow reads search/excerpts items and the owners of questions/answers."""

    def test_excerpts_shape(self):
        res = live_fetch(f'{API}/search/excerpts?order=desc&q=dns.google&site=stackoverflow', useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('quota_remaining', data)
        self.assertTrue(data['items'])
        for item in data['items']:
            self.assertIn(item['item_type'], ['question', 'answer'])
            self.assertIsInstance(item['question_id'], int)
            self.assertIn('body', item)
            self.assertIn('excerpt', item)
            if item['item_type'] == 'answer':
                self.assertIsInstance(item['answer_id'], int)

    def test_owner_shape(self):
        res = live_fetch(f'{API}/answers/79444555?order=desc&sort=activity&pagesize=100&site=stackoverflow',
                         useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        item = json.loads(res['content'])['items'][0]
        self.assertEqual(79444555, item['answer_id'])
        self.assertIn('user_type', item['owner'])
        self.assertIn('display_name', item['owner'])

    def test_error_shape(self):
        res = live_fetch(f'{API}/search/excerpts?q=example.com&site=stackoverflow&key=invalidkey', useragent='SpiderFoot')
        self.assertEqual('400', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('bad_parameter', data['error_name'])
        self.assertIn('`key`', data['error_message'])
