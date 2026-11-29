import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://api.metadefender.com/v4'


class TestLiveMetadefender(unittest.TestCase):
    """The MetaDefender Cloud v4 reputation endpoints sfp_metadefender calls still exist."""

    def test_endpoints_reject_bad_key_with_json_401(self):
        for path in ('ip/8.8.8.8', 'domain/spiderfoot.net'):
            with self.subTest(path=path):
                res = live_fetch(f'{API}/{path}', headers={'apikey': 'invalid', 'Accept': 'application/json'})
                self.assertEqual('401', res['code'])
                self.assertEqual(401000, json.loads(res['content'])['error']['code'])

    def test_unknown_route_is_a_404(self):
        res = live_fetch(f'{API}/no-such-endpoint/8.8.8.8', headers={'apikey': 'invalid'})
        self.assertEqual('404', res['code'])

    def test_ip_lookup_shape(self):
        key = live_key('METADEFENDER')
        res = live_fetch(f'{API}/ip/8.8.8.8', headers={'apikey': key, 'Accept': 'application/json'})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        sources = data['lookup_results']['sources']
        self.assertTrue(sources)
        for field in ('provider', 'assessment', 'status'):
            self.assertIn(field, sources[0])
        self.assertIn('name', data['geo_info']['country'])
