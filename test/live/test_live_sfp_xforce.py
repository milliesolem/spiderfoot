import base64
import json
import os
import unittest

import pytest

from test.live.conftest import live_fetch, live_key

API = 'https://api.xforce.ibmcloud.com'


class TestLiveXforce(unittest.TestCase):
    """The X-Force Exchange API still answers where and how sfp_xforce expects."""

    def test_endpoints_exist_and_require_auth(self):
        for path in ('ipr/history', 'ipr/malware', 'resolve'):
            with self.subTest(path=path):
                res = live_fetch(f'{API}/{path}/8.8.8.8', headers={'Accept': 'application/json'})
                self.assertEqual('401', res['code'])
                self.assertIn('error', json.loads(res['content']))

    def test_openapi_spec_still_documents_the_paths(self):
        res = live_fetch(f'{API}/doc/swagger.yaml')
        self.assertEqual('200', res['code'])
        for path in ('/ipr/history/{ip}:', '/ipr/malware/{ip}:', '/resolve/{input}:'):
            self.assertIn(path, res['content'])

    def test_history_shape(self):
        key = live_key('XFORCE')
        password = os.environ.get('SF_KEY_XFORCE_PASSWORD', '')
        if not password:
            pytest.skip('SF_KEY_XFORCE_PASSWORD not set')
        token = base64.b64encode(f'{key}:{password}'.encode()).decode()
        res = live_fetch(f'{API}/ipr/history/8.8.8.8', headers={'Accept': 'application/json', 'Authorization': f'Basic {token}'})
        self.assertEqual('200', res['code'])
        history = json.loads(res['content'])['history']
        self.assertTrue(history)
        for key in ('created', 'reason', 'score', 'cats'):
            self.assertIn(key, history[0])
