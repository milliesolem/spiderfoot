import json
import os
import unittest
import urllib.parse

from test.live.conftest import live_fetch

API = 'https://api.phishstats.info/api/phishing'


class TestLivePhishstats(unittest.TestCase):
    """PhishStats still answers an (ip,eq,...) filter with a JSON list of records.

    Anonymous access is limited to 50 requests a day per IP, so this check makes a single
    request (with SF_KEY_PHISHSTATS if set).
    """

    def test_ip_filter_shape(self):
        headers = {'Accept': 'application/json'}
        if os.environ.get('SF_KEY_PHISHSTATS'):
            headers['X-API-Key'] = os.environ['SF_KEY_PHISHSTATS']
        # 8.8.8.8 has carried a phishing record since 2025-12; any record must echo the queried ip.
        params = urllib.parse.urlencode({'_where': '(ip,eq,8.8.8.8)', '_sort': '-id', '_size': 1})
        res = live_fetch(f'{API}?{params}', headers=headers)
        if res['code'] == '429':
            self.skipTest('PhishStats daily quota for this IP is used up')
        if res['code'] in ('502', '503', '504'):
            # seen 2026-11-29: Cloudflare 502 "origin overloaded" with Retry-After: 60
            self.skipTest(f"PhishStats origin unavailable (HTTP {res['code']})")
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIsInstance(data, list)
        self.assertLessEqual(len(data), 1)
        for record in data:
            self.assertEqual('8.8.8.8', record['ip'])
            self.assertRegex(record['hash'], r'^[0-9a-f]{64}$')
