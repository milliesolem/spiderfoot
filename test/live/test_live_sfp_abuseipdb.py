import json
import unittest

from test.live.conftest import live_fetch, live_key

BLACKLIST = 'https://api.abuseipdb.com/api/v2/blacklist?limit=10&plaintext=1'


class TestLiveAbuseipdb(unittest.TestCase):
    """The AbuseIPDB v2 blacklist endpoint that sfp_abuseipdb reads still exists."""

    def test_blacklist_rejects_bad_key_with_json_401(self):
        res = live_fetch(BLACKLIST, headers={'Key': 'invalid', 'Accept': 'text/plain'})
        self.assertEqual('401', res['code'])
        errors = json.loads(res['content'])['errors']
        self.assertEqual(401, errors[0]['status'])
        self.assertIn('detail', errors[0])

    def test_blacklist_plaintext_shape(self):
        # The free plan allows 5 blacklist requests a day.
        key = live_key('ABUSEIPDB')
        res = live_fetch(BLACKLIST, headers={'Key': key, 'Accept': 'text/plain'})
        self.assertEqual('200', res['code'])
        lines = [x for x in res['content'].splitlines() if x.strip()]
        self.assertTrue(lines)
        self.assertNotIn('{', res['content'][:1])
