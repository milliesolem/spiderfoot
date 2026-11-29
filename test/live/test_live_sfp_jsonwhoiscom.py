import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://jsonwhois.com/api/v1/whois?domain=google.com'


class TestLiveJsonwhoiscom(unittest.TestCase):
    """jsonwhois.com still serves the error and record shapes sfp_jsonwhoiscom parses."""

    def test_unknown_key_is_reported_in_a_200_json_body(self):
        res = live_fetch(API, headers={'Accept': 'application/json', 'Authorization': 'Token token=invalid'})
        self.assertEqual('200', res['code'])
        self.assertEqual({'error': 'Incorrect API Key'}, json.loads(res['content']))

    def test_missing_key_is_a_401(self):
        res = live_fetch(API, headers={'Accept': 'application/json'})
        self.assertEqual('401', res['code'])

    def test_whois_record_shape(self):
        key = live_key('JSONWHOISCOM')
        res = live_fetch(API, headers={'Accept': 'application/json', 'Authorization': f'Token token={key}'})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ('registrar', 'nameservers', 'registrant_contacts', 'admin_contacts',
                      'technical_contacts', 'raw', 'available?'):
            self.assertIn(field, data)
        self.assertIn('name', data['nameservers'][0])
