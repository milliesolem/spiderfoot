import json
import time
import unittest

from test.live.conftest import live_fetch


class TestLiveIpapiCo(unittest.TestCase):
    """ipapi.co still serves, keyless, the JSON that sfp_ipapico parses."""

    def fetch(self, ip):
        # The module's own user agent: browser-like ones get a Cloudflare 403
        # challenge page, so a failure here means that block now covers it too.
        res = live_fetch(f'https://ipapi.co/{ip}/json/', useragent='SpiderFoot')
        if res['code'] != '429':
            return res
        # the free tier allows short bursts only; wait as told and retry once
        time.sleep(min(float(json.loads(res['content']).get('wait', 1)), 10) + 1)
        return live_fetch(f'https://ipapi.co/{ip}/json/', useragent='SpiderFoot')

    def test_lookup_shape(self):
        res = self.fetch('8.8.8.8')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ('city', 'region', 'region_code', 'country', 'country_name', 'latitude', 'longitude'):
            self.assertIn(field, data)
        self.assertEqual('US', data['country'])

    def test_reserved_address_shape(self):
        time.sleep(2)
        res = self.fetch('10.0.0.1')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIs(True, data['error'])
        self.assertIn('reason', data)
