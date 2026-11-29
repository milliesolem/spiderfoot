import json
import unittest

from test.live.conftest import live_fetch, live_key

URL = 'https://emailrep.io/bill@microsoft.com'


class TestLiveEmailrep(unittest.TestCase):
    """emailrep.io still serves the query API, now key-only."""

    def test_unauthenticated_api_is_disabled(self):
        res = live_fetch(URL, headers={'Accept': 'application/json'}, useragent='SpiderFoot')
        self.assertEqual('429', res['code'])
        self.assertEqual('fail', json.loads(res['content'])['status'])

    def test_bad_key_is_rejected_with_json_401(self):
        res = live_fetch(URL, headers={'Accept': 'application/json', 'Key': 'invalid'}, useragent='SpiderFoot')
        self.assertEqual('401', res['code'])
        self.assertEqual('fail', json.loads(res['content'])['status'])

    def test_query_shape(self):
        key = live_key('EMAILREP')
        res = live_fetch(URL, headers={'Accept': 'application/json', 'Key': key}, useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        details = json.loads(res['content'])['details']
        for field in ('credentials_leaked', 'malicious_activity'):
            self.assertIn(field, details)
