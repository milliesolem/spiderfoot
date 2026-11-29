import json
import unittest

from test.live.conftest import live_fetch, live_key


class TestLiveFullhunt(unittest.TestCase):
    """FullHunt domain details API, as parsed by sfp_fullhunt."""

    def test_api_requires_a_key(self):
        res = live_fetch('https://fullhunt.io/api/v1/domain/spiderfoot.net/details')
        self.assertEqual('401', res['code'])
        self.assertEqual({'message': 'Unauthorized access', 'success': False}, json.loads(res['content']))

    def test_domain_details_lists_hosts(self):
        key = live_key('FULLHUNT')
        res = live_fetch('https://fullhunt.io/api/v1/domain/spiderfoot.net/details', headers={'X-API-KEY': key})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIsInstance(data['hosts'], list)
        for host in data['hosts']:
            for field in ['host', 'dns', 'network_ports']:
                self.assertIn(field, host)
