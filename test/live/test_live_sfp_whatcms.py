import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://whatcms.org/API/Tech'


class TestLiveWhatcms(unittest.TestCase):
    """whatcms.org still serves the API/Tech result shape sfp_whatcms parses."""

    def test_bad_key_returns_result_code_101(self):
        res = live_fetch(f'{API}?key=invalid&url=spiderfoot.net')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual(101, data['result']['code'])
        self.assertIn('results', data)

    def test_tech_shape(self):
        key = live_key('WHATCMS')
        res = live_fetch(f'{API}?key={key}&url=blog.mozilla.org', timeout=25)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn(data['result']['code'], [200, 201])
        for r in data.get('results', []):
            self.assertIn('name', r)
