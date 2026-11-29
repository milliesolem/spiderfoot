import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://api.whoxy.com/'


class TestLiveWhoxy(unittest.TestCase):
    """api.whoxy.com still serves the reverse whois shape sfp_whoxy parses."""

    def test_bad_key_returns_status_zero_with_a_reason(self):
        res = live_fetch(f'{API}?key=invalid&reverse=whois&email=domain%40example.com', useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual(0, data['status'])
        self.assertIn('status_reason', data)

    def test_documented_sample_still_uses_cursor_pagination(self):
        res = live_fetch('https://www.whoxy.com/sample/reverseWhois.json')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual(1, data['status'])
        self.assertIn('search_after', data)
        self.assertIn('domain_name', data['search_result'][0])

    def test_reverse_whois_shape(self):
        key = live_key('WHOXY')
        res = live_fetch(f'{API}?key={key}&reverse=whois&email=domain%40example.com', useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual(1, data['status'])
        self.assertIsInstance(data['search_result'], list)
