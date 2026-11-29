import json
import unittest
import urllib.parse

from test.live.conftest import live_fetch, live_key

API = 'https://api.shodan.io/shodan/host'


class TestLiveShodan(unittest.TestCase):
    """The SHODAN host API still serves the fields sfp_shodan parses."""

    def test_unknown_host_is_404_json_error(self):
        res = live_fetch(f'{API}/192.0.2.1?key=invalidkey', useragent='SpiderFoot')
        self.assertEqual('404', res['code'])
        self.assertIn('error', json.loads(res['content']))

    def test_host_shape(self):
        key = live_key('SHODAN')
        res = live_fetch(f'{API}/1.1.1.1?key={key}', useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ('country_name', 'city', 'data'):
            self.assertIn(field, data)
        self.assertTrue(data['data'])
        service = data['data'][0]
        for field in ('port', 'data', 'asn'):
            self.assertIn(field, service)

    def test_search_shape(self):
        key = live_key('SHODAN')
        q = urllib.parse.urlencode({'query': 'hostname:one.one.one.one', 'key': key})
        res = live_fetch(f'{API}/search?{q}', useragent='SpiderFoot')
        # Free keys cannot spend query credits on filtered searches.
        self.assertIn(res['code'], ['200', '402', '403'])
        if res['code'] == '200':
            data = json.loads(res['content'])
            self.assertIn('matches', data)
            self.assertIn('total', data)
