import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://networksdb.io/api'


class TestLiveNetworksdb(unittest.TestCase):
    """The NetworksDB API still answers on the endpoints sfp_networksdb posts to."""

    def test_docs_still_list_the_endpoints_and_fields(self):
        # The API answers 403 "wrong API key" for any path, even one that does
        # not exist, so endpoint presence is checked against the public docs.
        res = live_fetch(f'{API}/docs')
        self.assertEqual('200', res['code'])
        docs = res['content']
        for path in ('ip-info', 'ip-geo', 'reverse-dns', 'dns'):
            self.assertIn(f'https://networksdb.io/api/{path}', docs)
        self.assertIn('X-Api-Key', docs)
        for field in ('"cidr"', '"city"', '"state"', '"country"', '"latitude"', '"longitude"', '"results"'):
            self.assertIn(field, docs.replace('&quot;', '"'))

    def test_endpoints_reject_bad_key_with_json_403(self):
        for path in ('ip-info', 'ip-geo', 'reverse-dns', 'dns'):
            with self.subTest(path=path):
                res = live_fetch(f'{API}/{path}', postData='ip=8.8.8.8&domain=example.com',
                                 headers={'X-Api-Key': 'invalid', 'Accept': 'application/json'})
                self.assertEqual('403', res['code'])
                self.assertEqual('wrong API key', json.loads(res['content'])['error'])

    def test_ip_info_and_geo_shape(self):
        key = live_key('NETWORKSDB')
        headers = {'X-Api-Key': key, 'Accept': 'application/json'}
        res = live_fetch(f'{API}/ip-info', postData='ip=8.8.8.8', headers=headers)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('cidr', data['network'])

        res = live_fetch(f'{API}/ip-geo', postData='ip=8.8.8.8', headers=headers)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ('city', 'state', 'country', 'latitude', 'longitude'):
            self.assertIn(field, data)

    def test_forward_dns_shape(self):
        key = live_key('NETWORKSDB')
        res = live_fetch(f'{API}/dns', postData='domain=example.com',
                         headers={'X-Api-Key': key, 'Accept': 'application/json'})
        self.assertEqual('200', res['code'])
        self.assertIsInstance(json.loads(res['content'])['results'], list)
