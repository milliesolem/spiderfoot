import base64
import json
import unittest

from test.live.conftest import live_fetch, live_key

URL = ('https://api.certspotter.com/v1/issuances?domain=spiderfoot.net&include_subdomains=true'
       '&match_wildcards=true&expand=dns_names&expand=issuer&expand=cert_der')


class TestLiveCertspotter(unittest.TestCase):
    """SSLMate CT Search API v1 issuances, as parsed by sfp_certspotter."""

    def check_issuances(self, res):
        if res['code'] == '429':
            self.skipTest('CertSpotter hourly limit reached')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIsInstance(data, list)
        self.assertTrue(data)
        for issuance in data:
            for field in ['id', 'dns_names', 'issuer', 'cert_der', 'not_after']:
                self.assertIn(field, issuance)
            self.assertIsInstance(issuance['dns_names'], list)
            # cert_der is base64 DER, wrapped into PEM by the module
            self.assertTrue(base64.b64decode(issuance['cert_der']).startswith(b'\x30'))

    def test_unauthenticated_issuances(self):
        self.check_issuances(live_fetch(URL, headers={'Accept': 'application/json'}))

    def test_unknown_key_is_rejected_with_error_object(self):
        auth = 'Basic ' + base64.b64encode(b'invalidkey123:').decode()
        res = live_fetch('https://api.certspotter.com/v1/issuances?domain=spiderfoot.net',
                         headers={'Authorization': auth})
        self.assertEqual('401', res['code'])
        self.assertEqual('bad_credentials', json.loads(res['content'])['code'])

    def test_authenticated_issuances(self):
        key = live_key('CERTSPOTTER')
        auth = 'Basic ' + base64.b64encode(f'{key}:'.encode()).decode()
        self.check_issuances(live_fetch(URL, headers={'Accept': 'application/json', 'Authorization': auth}))
