import json
import unittest

from test.live.conftest import live_fetch, live_key


class TestLiveLeakix(unittest.TestCase):
    """LeakIX host/domain API, as parsed by sfp_leakix."""

    def test_api_requires_a_key(self):
        res = live_fetch('https://leakix.net/host/1.1.1.1', headers={'Accept': 'application/json'})
        self.assertEqual('401', res['code'])
        self.assertEqual('Invalid API key', json.loads(res['content']))

    def test_domain_lookup_returns_l9format_services(self):
        key = live_key('LEAKIX')
        res = live_fetch('https://leakix.net/domain/leakix.net',
                         headers={'Accept': 'application/json', 'api-key': key})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('Services', data)
        self.assertIn('Leaks', data)
        for service in data['Services'] or []:
            for field in ['ip', 'host', 'port', 'http', 'service', 'geoip']:
                self.assertIn(field, service)
            self.assertIn('header', service['http'])
            self.assertIn('software', service['service'])
