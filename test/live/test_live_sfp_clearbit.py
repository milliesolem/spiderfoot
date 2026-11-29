import base64
import json
import unittest

from test.live.conftest import live_fetch, live_key

URL = 'https://person-stream.clearbit.com/v2/combined/find?email=alex%40clearbit.com'


def auth(key):
    return {'Accept': 'application/json', 'Authorization': 'Basic ' + base64.b64encode(f'{key}:'.encode()).decode()}


class TestLiveClearbit(unittest.TestCase):
    """The Combined (streaming) API sfp_clearbit calls still exists."""

    def test_combined_rejects_bad_key_with_json_401(self):
        res = live_fetch(URL, headers=auth('sk_invalid'))
        self.assertEqual('401', res['code'])
        self.assertEqual('invalid_api_key', json.loads(res['content'])['error']['type'])

    def test_combined_shape(self):
        key = live_key('CLEARBIT')
        res = live_fetch(URL, headers=auth(key), timeout=30)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('person', data)
        self.assertIn('company', data)
        self.assertIn('fullName', data['person']['name'])
        for field in ('domainAliases', 'site', 'geo'):
            self.assertIn(field, data['company'])
        for field in ('phoneNumbers', 'emailAddresses'):
            self.assertIn(field, data['company']['site'])
