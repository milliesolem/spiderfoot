import json
import unittest

from test.live.conftest import live_fetch


class TestLiveMaltiverse(unittest.TestCase):
    """The keyless Maltiverse IP lookup sfp_maltiverse reads keeps its shape.

    Anonymous callers get 20 lookups a day, so this makes a single request.
    """

    def test_ip_lookup_shape(self):
        res = live_fetch('https://api.maltiverse.com/ip/185.220.101.1', headers={'Accept': 'application/json'})
        if res['code'] == '429':
            self.skipTest('Maltiverse anonymous daily limit reached')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('185.220.101.1', data['ip_addr'])
        self.assertIn('classification', data)
        self.assertTrue(data['blacklist'])
        for field in ('description', 'last_seen'):
            self.assertIn(field, data['blacklist'][0])
        # The age filter parses this format.
        self.assertRegex(data['blacklist'][0]['last_seen'], r'^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$')
