import json
import unittest
import urllib.parse

from test.live.conftest import live_fetch, live_key

FEODO = 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt'
URLHAUS = 'https://urlhaus-api.abuse.ch/v2/files/exports/{}/recent.csv'


class TestLiveAbusech(unittest.TestCase):
    """Feodo Tracker and the URLhaus export still serve what sfp_abusech parses."""

    def test_feodo_ip_blocklist_shape(self):
        res = live_fetch(FEODO)
        self.assertEqual('200', res['code'])
        lines = [line.strip() for line in res['content'].split('\n') if line.strip()]
        self.assertIn('abuse.ch Feodo Tracker', lines[1])
        # One IPv4 address per line, everything else is a '#' comment. The list may legitimately be empty.
        for line in lines:
            if not line.startswith('#'):
                self.assertRegex(line, r'^\d{1,3}(\.\d{1,3}){3}$')

    def test_urlhaus_export_rejects_bad_key(self):
        res = live_fetch(URLHAUS.format('invalid-sf-live-check'))
        self.assertEqual('401', res['code'])
        self.assertEqual({'status': 401, 'message': 'Invalid auth token'}, json.loads(res['content']))

    def test_urlhaus_recent_export_shape(self):
        key = live_key('ABUSECH')
        res = live_fetch(URLHAUS.format(urllib.parse.quote(key, safe='')))
        self.assertEqual('200', res['code'])
        rows = [line for line in res['content'].splitlines() if line.strip() and not line.startswith('#')]
        self.assertTrue(rows)
        # The parser takes the first http(s) field of each row as the malware URL.
        self.assertRegex(rows[0], r'"https?://')
