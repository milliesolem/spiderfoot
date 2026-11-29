import json
import unittest

from test.live.conftest import live_fetch, live_key


class TestLiveProjectdiscovery(unittest.TestCase):
    """ProjectDiscovery Chaos subdomains API, as parsed by sfp_projectdiscovery."""

    def test_api_requires_a_key(self):
        res = live_fetch('https://dns.projectdiscovery.io/dns/spiderfoot.net/subdomains')
        self.assertEqual('401', res['code'])
        self.assertEqual('unauthorized', json.loads(res['content'])['error'])

    def test_subdomains_are_labels(self):
        key = live_key('PROJECTDISCOVERY')
        res = live_fetch('https://dns.projectdiscovery.io/dns/hackerone.com/subdomains', headers={'Authorization': key})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('hackerone.com', data['domain'])
        self.assertIsInstance(data['subdomains'], list)
        for label in data['subdomains']:
            self.assertFalse(label.endswith('hackerone.com'))
