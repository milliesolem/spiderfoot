import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://api.viewdns.info'


class TestLiveViewdns(unittest.TestCase):
    """api.viewdns.info still serves what sfp_viewdns parses."""

    def test_bad_key_is_rejected_with_a_json_401(self):
        res = live_fetch(f'{API}/reversewhois/?apikey=invalid&q=domain%40example.com&page=1&output=json',
                         useragent='SpiderFoot')
        self.assertEqual('401', res['code'])
        data = json.loads(res['content'])
        self.assertIs(False, data['success'])
        self.assertIn('message', data['error'])

    def test_reverse_ip_shape(self):
        key = live_key('VIEWDNS')
        res = live_fetch(f'{API}/reverseip/?apikey={key}&host=8.8.8.8&page=1&output=json', useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('query', data)
        self.assertIsInstance(data['response']['domains'], list)
        for d in data['response']['domains']:
            self.assertIn('name', d)

    def test_reverse_whois_shape(self):
        key = live_key('VIEWDNS')
        res = live_fetch(f'{API}/reversewhois/?apikey={key}&q=domain%40example.com&page=1&output=json',
                         useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('query', data)
        self.assertIn('total_pages', data['response'])
        for m in data['response'].get('matches', []):
            self.assertIn('domain', m)
