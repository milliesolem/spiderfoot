import unittest

from test.live.conftest import live_fetch


class TestLiveHackertarget(unittest.TestCase):
    """HackerTarget keyless API (50 calls/day/IP), as parsed by sfp_hackertarget."""

    def fetch(self, url):
        res = live_fetch(url)
        if res['content'] and 'api count exceeded' in res['content'].lower():
            self.skipTest('HackerTarget daily quota used up')
        return res

    def test_reverse_ip_lookup_is_plain_text_hosts(self):
        res = self.fetch('https://api.hackertarget.com/reverseiplookup/?q=8.8.8.8')
        self.assertEqual('200', res['code'])
        self.assertIn('x-api-quota', res['headers'])
        hosts = res['content'].splitlines()
        self.assertTrue(hosts)
        for host in hosts:
            self.assertNotIn(' ', host)

    def test_zone_transfer_lists_dig_records(self):
        res = self.fetch('https://api.hackertarget.com/zonetransfer/?q=zonetransfer.me')
        self.assertEqual('200', res['code'])
        self.assertIn('-t axfr', res['content'])
        self.assertRegex(res['content'], r'(?m)^www\.zonetransfer\.me\.\s+\d+\s+IN\s+A\s')
