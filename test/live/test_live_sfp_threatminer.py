import json
import unittest

from test.live.conftest import live_fetch

API = 'https://api.threatminer.org/v2'


class TestLiveThreatMiner(unittest.TestCase):
    """The ThreatMiner v2 API still serves what sfp_threatminer parses.

    As of 2026-11-29 every threatminer.org host answers with Cloudflare
    "error code: 522" (origin unreachable), so this check fails until the
    service is back; the message says so explicitly. The Internet Archive's
    captures of threatminer.org are 200 up to 2026-08-11 and 522 from
    2026-09-14, so the outage began between those dates.
    """

    def fetch(self, url):
        res = live_fetch(url, useragent='SpiderFoot')
        if res['code'] is None or res['code'].startswith('5'):
            self.fail(f"ThreatMiner unavailable: HTTP {res['code']} {str(res['content'])[:60]!r}")
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for key in ('status_code', 'status_message', 'results'):
            self.assertIn(key, data)
        return data

    def test_host_passive_dns_shape(self):
        data = self.fetch(f'{API}/host.php?q=216.58.213.110&rt=2')
        self.assertEqual('200', data['status_code'])
        for key in ('domain', 'first_seen', 'last_seen'):
            self.assertIn(key, data['results'][0])

    def test_domain_subdomains_shape(self):
        data = self.fetch(f'{API}/domain.php?q=google.com&rt=5')
        self.assertIn(data['status_code'], ['200', '404'])
        self.assertTrue(all(isinstance(h, str) for h in data['results']))
