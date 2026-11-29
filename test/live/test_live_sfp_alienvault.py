import json
import unittest

from test.live.conftest import live_fetch

API = 'https://otx.alienvault.com/api/v1/indicators'
HEADERS = {'Accept': 'application/json'}


class TestLiveAlienvault(unittest.TestCase):
    """The OTX indicator sections sfp_alienvault parses still answer with the same shape.

    These sections are readable without an OTX key; the module sends one anyway.
    """

    def test_general_section_lists_pulses(self):
        # A long-lived Tor exit relay, referenced by many pulses.
        res = live_fetch(f'{API}/IPv4/185.220.101.1/general', headers=HEADERS, timeout=60)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('validation', data)
        pulses = data['pulse_info']['pulses']
        self.assertTrue(pulses)
        for field in ('name', 'modified'):
            self.assertIn(field, pulses[0])

    def test_general_section_marks_whitelisted_ips(self):
        res = live_fetch(f'{API}/IPv4/8.8.8.8/general', headers=HEADERS, timeout=60)
        self.assertEqual('200', res['code'])
        sources = [v.get('source') for v in json.loads(res['content'])['validation']]
        self.assertIn('whitelist', sources)

    def test_hostname_url_list_shape(self):
        res = live_fetch(f'{API}/hostname/spiderfoot.net/url_list?page=1&limit=5', headers=HEADERS, timeout=60)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('has_next', data)
        self.assertIn('url', data['url_list'][0])

    def test_passive_dns_shape(self):
        res = live_fetch(f'{API}/hostname/www.spiderfoot.net/passive_dns', headers=HEADERS, timeout=90)
        self.assertEqual('200', res['code'])
        records = json.loads(res['content'])['passive_dns']
        self.assertTrue(records)
        for field in ('hostname', 'address', 'last'):
            self.assertIn(field, records[0])
