import json
import unittest

from test.live.conftest import live_fetch, live_key


class TestLiveC99(unittest.TestCase):
    """C99 API endpoints used by sfp_c99."""

    def test_unknown_key_is_reported_in_body(self):
        res = live_fetch('https://api.c99.nl/subdomainfinder?domain=spiderfoot.net&json', headers={'X-Api-Key': 'invalid'})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertFalse(data['success'])
        self.assertIn('key', data['error'].lower())

    def test_used_endpoints_are_still_documented(self):
        res = live_fetch('https://api.c99.nl/documentation?spec=json')
        self.assertEqual('200', res['code'])
        paths = json.loads(res['content'])['paths']
        for path in ['/subdomainfinder', '/phonelookup', '/firewalldetector', '/ip2domains', '/geoip']:
            self.assertIn(path, paths)

    def test_subdomainfinder(self):
        key = live_key('C99')
        res = live_fetch('https://api.c99.nl/subdomainfinder?domain=spiderfoot.net&json', headers={'X-Api-Key': key})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertTrue(data['success'])
        for entry in data['subdomains']:
            self.assertIn('subdomain', entry)
