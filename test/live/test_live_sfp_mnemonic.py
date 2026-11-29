import json
import unittest

from test.live.conftest import live_fetch


class TestLiveMnemonic(unittest.TestCase):
    """The keyless Mnemonic PassiveDNS v3 API still serves what sfp_mnemonic parses."""

    def query(self, value):
        res = live_fetch(f'https://api.mnemonic.no/pdns/v3/{value}?limit=5&offset=0')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual(200, data['responseCode'])
        for key in ('count', 'size', 'data'):
            self.assertIn(key, data)
        return data

    def test_ip_lookup_returns_hosts_answering_with_the_ip(self):
        data = self.query('2606:4700:4700::1111')
        self.assertTrue(data['data'])
        for rec in data['data']:
            for key in ('query', 'answer', 'rrtype', 'lastSeenTimestamp', 'lastUpdatedTimestamp'):
                self.assertIn(key, rec)
        hosts = {r['query'] for r in data['data'] if r['rrtype'] == 'aaaa' and r['answer'] == '2606:4700:4700::1111'}
        self.assertTrue(hosts)

    def test_domain_lookup_returns_records_for_the_name(self):
        data = self.query('spiderfoot.net')
        self.assertTrue(any(r['query'] == 'spiderfoot.net' and r['rrtype'] == 'a' for r in data['data']))

    def test_unknown_name_returns_empty_data(self):
        data = self.query('nonexistent-zz9q.example')
        self.assertEqual(0, data['count'])
        self.assertEqual([], data['data'])
