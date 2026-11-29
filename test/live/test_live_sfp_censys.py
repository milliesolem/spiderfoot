import json
import unittest

from test.live.conftest import live_fetch, live_key

HOST = 'https://api.platform.censys.io/v3/global/asset/host/8.8.8.8'
ACCEPT = 'application/vnd.censys.api.v3.host.v1+json'


class TestLiveCensys(unittest.TestCase):
    """The Censys Platform host lookup that sfp_censys uses still exists."""

    def test_host_lookup_rejects_bad_token_with_json_401(self):
        res = live_fetch(HOST, headers={'Authorization': 'Bearer invalid', 'Accept': ACCEPT})
        self.assertEqual('401', res['code'])
        self.assertEqual(401, json.loads(res['content'])['error']['code'])

    def test_legacy_search_api_stays_decommissioned(self):
        # sfp_censys moved off this API; if it ever answers differently, the old docs links need a look.
        res = live_fetch('https://search.censys.io/api/v2/hosts/8.8.8.8')
        self.assertIn(res['code'], ['403', '404', '410'])

    def test_host_lookup_shape(self):
        # Spends one credit of the token's account.
        token = live_key('CENSYS')
        res = live_fetch(HOST, headers={'Authorization': f'Bearer {token}', 'Accept': ACCEPT})
        self.assertEqual('200', res['code'])
        host = json.loads(res['content'])['result']['resource']
        for field in ('ip', 'location', 'autonomous_system', 'services'):
            self.assertIn(field, host)
        self.assertIn('asn', host['autonomous_system'])
        self.assertIn('port', host['services'][0])
        self.assertIn('transport_protocol', host['services'][0])
