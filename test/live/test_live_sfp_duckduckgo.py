import json
import unittest

from test.live.conftest import live_fetch


class TestLiveDuckDuckGo(unittest.TestCase):
    """The Instant Answer API still serves the fields sfp_duckduckgo parses."""

    def test_instant_answer_shape(self):
        res = live_fetch('https://api.duckduckgo.com/?q=google.com&format=json&no_html=1', useragent='SpiderFoot')
        # The API has answered with 202 (not 200) since at least 2026; the module accepts both.
        self.assertIn(res['code'], ['200', '202'])
        data = json.loads(res['content'])
        for key in ('Heading', 'AbstractText', 'RelatedTopics'):
            self.assertIn(key, data)
        self.assertTrue(data['Heading'])
        self.assertTrue(data['AbstractText'])
        self.assertTrue(any(isinstance(t, dict) and t.get('Text') for t in data['RelatedTopics']))
