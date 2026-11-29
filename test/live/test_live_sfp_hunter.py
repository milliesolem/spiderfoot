import json
import unittest

from test.live.conftest import live_fetch, live_key

URL = 'https://api.hunter.io/v2/domain-search?domain=stripe.com&offset=0&limit=10'


class TestLiveHunter(unittest.TestCase):
    """api.hunter.io/v2/domain-search still serves the shape sfp_hunter parses."""

    def test_domain_search_with_test_key(self):
        # "test-api-key" validates the parameters and always returns the same dummy data.
        res = live_fetch(URL, headers={'X-API-KEY': 'test-api-key'}, useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('results', data['meta'])
        email = data['data']['emails'][0]
        for field in ('value', 'first_name', 'last_name'):
            self.assertIn(field, email)

    def test_bad_key_is_rejected_with_json_401(self):
        res = live_fetch(URL, headers={'X-API-KEY': 'invalid'}, useragent='SpiderFoot')
        self.assertEqual('401', res['code'])
        self.assertEqual('authentication_failed', json.loads(res['content'])['errors'][0]['id'])

    def test_domain_search_with_real_key(self):
        key = live_key('HUNTER')
        res = live_fetch('https://api.hunter.io/v2/domain-search?domain=hunter.io&offset=0&limit=10',
                         headers={'X-API-KEY': key}, useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('emails', data['data'])
        self.assertIn('results', data['meta'])
