import json
import os
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://neutrinoapi.net'


def post(endpoint, data, user='invalid', key='invalid'):
    return live_fetch(f'{API}/{endpoint}', postData=data,
                      headers={'User-ID': user, 'API-Key': key,
                               'Content-Type': 'application/x-www-form-urlencoded'})


class TestLiveNeutrinoapi(unittest.TestCase):
    """The NeutrinoAPI endpoints sfp_neutrinoapi posts to still exist."""

    def test_endpoints_reject_bad_credentials_with_api_error_43(self):
        # An endpoint that does not exist answers 45 even without valid
        # credentials, so a 43 below proves the endpoint is still there.
        res = post('no-such-endpoint', 'ip=1.1.1.1')
        self.assertEqual('400', res['code'])
        self.assertEqual(45, json.loads(res['content'])['api-error'])

        for endpoint in ('ip-info', 'ip-blocklist', 'host-reputation', 'phone-validate'):
            with self.subTest(endpoint=endpoint):
                res = post(endpoint, 'ip=1.1.1.1&host=1.1.1.1&number=%2B6495552000')
                self.assertEqual('403', res['code'])
                self.assertEqual(43, json.loads(res['content'])['api-error'])

    def test_ip_info_and_blocklist_shape(self):
        key = live_key('NEUTRINOAPI')
        user = os.environ.get('SF_KEY_NEUTRINOAPI_USER', '')
        if not user:
            self.skipTest('SF_KEY_NEUTRINOAPI_USER not set')

        res = post('ip-info', 'ip=1.1.1.1', user, key)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ('city', 'region', 'country-code', 'valid', 'is-bogon'):
            self.assertIn(field, data)

        res = post('ip-blocklist', 'ip=1.1.1.1&vpn-lookup=true', user, key)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ('is-listed', 'is-proxy', 'is-tor', 'is-vpn', 'blocklists'):
            self.assertIn(field, data)
