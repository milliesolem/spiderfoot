import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://whoisology.com/api'
QUERY = 'request=flat&field=email&value=domain%40example.com&level=Registrant%7CAdmin%7CTec%7CBilling%7COther'


class TestLiveWhoisology(unittest.TestCase):
    """whoisology.com still answers the request=flat API that sfp_whoisology uses."""

    def fetch(self, key):
        res = live_fetch(f'{API}?auth={key}&{QUERY}', useragent='SpiderFoot')
        body = res['content'] or ''
        if res['code'] == '403' and ('error code: 1005' in body or 'used Cloudflare to restrict access' in body):
            self.skipTest('Cloudflare bans this network (error 1005); run from another network')
        return res

    def test_api_endpoint_answers(self):
        res = self.fetch('invalid')
        self.assertIn(res['code'], ['200', '401', '403'])
        self.assertNotIn('<html', res['content'].lower())

    def test_flat_request_shape(self):
        res = self.fetch(live_key('WHOISOLOGY'))
        self.assertEqual('200', res['code'])
        self.assertIn('domains', json.loads(res['content']))
