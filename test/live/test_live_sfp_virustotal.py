import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://www.virustotal.com/api/v3'


class TestLiveVirusTotal(unittest.TestCase):
    """The VirusTotal API v3 still answers where and how sfp_virustotal expects."""

    def test_bad_key_gets_json_401(self):
        res = live_fetch(f'{API}/ip_addresses/8.8.8.8', headers={'x-apikey': 'invalid', 'Accept': 'application/json'})
        self.assertEqual('401', res['code'])
        self.assertEqual('WrongCredentialsError', json.loads(res['content'])['error']['code'])

    def test_ip_object_shape(self):
        key = live_key('VIRUSTOTAL')
        res = live_fetch(f'{API}/ip_addresses/8.8.8.8', headers={'x-apikey': key, 'Accept': 'application/json'})
        self.assertEqual('200', res['code'])
        stats = json.loads(res['content'])['data']['attributes']['last_analysis_stats']
        self.assertIn('malicious', stats)

    def test_domain_relationships_shape(self):
        key = live_key('VIRUSTOTAL')
        res = live_fetch(f'{API}/domains/google.com?relationships=subdomains,siblings',
                         headers={'x-apikey': key, 'Accept': 'application/json'})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])['data']
        self.assertIn('last_analysis_stats', data['attributes'])
        subs = data['relationships']['subdomains']['data']
        self.assertTrue(subs)
        self.assertIn('id', subs[0])
        self.assertIn('siblings', data['relationships'])
