import json
import unittest

from modules.sfp_isc import sfp_isc
from test.live.conftest import live_fetch

API = 'https://isc.sans.edu/api/ip/{}?json'


def fetch(ip):
    # ISC redirects some browser user agents to /properbots.html; check with the one the module sends.
    return live_fetch(API.format(ip), useragent=sfp_isc.USER_AGENT)


class TestLiveIsc(unittest.TestCase):
    """SANS ISC still answers /api/ip/<ip>?json with an "ip" object keyed by the queried address."""

    def test_ip_summary_shape(self):
        res = fetch('8.8.8.8')
        self.assertEqual('200', res['code'])
        self.assertEqual(API.format('8.8.8.8'), res['realurl'], 'the module User-Agent was redirected')
        info = json.loads(res['content'])['ip']
        self.assertEqual('8.8.8.8', info['number'])
        for key in ('count', 'attacks', 'as', 'network'):
            self.assertIn(key, info)

    def test_ipv6_is_still_unsupported(self):
        # sfp_isc skips IPv6 because ISC answers with a placeholder record; revisit if this changes.
        res = fetch('2606:4700:4700::1111')
        self.assertEqual('200', res['code'])
        info = json.loads(res['content'])['ip']
        self.assertNotEqual('2606:4700:4700::1111', info.get('number'))

    def test_bad_address_is_not_answered_with_a_record(self):
        # Usually {"error": "bad IP address"}; once seen answering with a placeholder "ip" object.
        # Either way sfp_isc must not find a record numbered with the queried value.
        res = fetch('notanip')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertTrue('error' in data or (data.get('ip') or {}).get('number') != 'notanip', data)
