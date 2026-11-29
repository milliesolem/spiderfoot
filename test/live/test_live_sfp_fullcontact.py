import json
import unittest

from test.live.conftest import live_fetch, live_key


def enrich(endpoint, key, body):
    return live_fetch(f'https://api.fullcontact.com/v3/{endpoint}', postData=json.dumps(body),
                      headers={'Authorization': f'Bearer {key}', 'Content-Type': 'application/json'})


class TestLiveFullcontact(unittest.TestCase):
    """The v3 Enrich endpoints sfp_fullcontact posts to still exist."""

    def test_endpoints_reject_bad_key_with_json_401(self):
        for endpoint, body in [('person.enrich', {'email': 'bart@fullcontact.com'}),
                               ('company.enrich', {'domain': 'fullcontact.com'})]:
            with self.subTest(endpoint=endpoint):
                res = enrich(endpoint, 'invalid', body)
                self.assertEqual('401', res['code'])
                self.assertEqual(401, json.loads(res['content'])['status'])

    def test_company_enrich_shape(self):
        key = live_key('FULLCONTACT')
        res = enrich('company.enrich', key, {'domain': 'fullcontact.com'})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('details', data)
        for field in ('emails', 'phones', 'locations'):
            self.assertIn(field, data['details'])
