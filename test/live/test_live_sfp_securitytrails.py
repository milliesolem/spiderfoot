import json
import unittest

from test.live.conftest import live_fetch, live_key


class TestLiveSecuritytrails(unittest.TestCase):
    """SecurityTrails subdomain and domain search APIs, as parsed by sfp_securitytrails."""

    def test_api_requires_a_key(self):
        res = live_fetch('https://api.securitytrails.com/v1/domain/spiderfoot.net/subdomains')
        self.assertEqual('401', res['code'])
        self.assertIn('check user credentials', res['content'])

    def test_subdomains(self):
        key = live_key('SECURITYTRAILS')
        res = live_fetch('https://api.securitytrails.com/v1/domain/spiderfoot.net/subdomains', headers={'APIKEY': key})
        self.assertEqual('200', res['code'])
        self.assertIsInstance(json.loads(res['content'])['subdomains'], list)

    def test_domains_list_search(self):
        key = live_key('SECURITYTRAILS')
        res = live_fetch('https://api.securitytrails.com/v1/domains/list?page=1',
                         headers={'APIKEY': key, 'Content-Type': 'application/json'},
                         postData=json.dumps({'filter': {'ipv4': '1.1.1.1'}}))
        if res['code'] == '403':
            self.skipTest('Domain search is not included in this SecurityTrails plan')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('record_count', data)
        for record in data['records']:
            self.assertIn('domain', record)
            self.assertIn('host_providers', record)
