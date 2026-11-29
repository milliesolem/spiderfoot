import json
import unittest

from test.live.conftest import live_fetch, live_key

ADDRESS = '1MX96CwmUJABMwAiU4PjSxjm1Avr2cDHPd'


class TestLiveBitcoinWhosWho(unittest.TestCase):
    """Bitcoin Who's Who still documents and serves the scam API sfp_bitcoinwhoswho calls."""

    def test_api_documentation_lists_the_scam_endpoint(self):
        res = live_fetch('https://www.bitcoinwhoswho.com/api')
        self.assertEqual('200', res['code'])
        self.assertIn('https://www.bitcoinwhoswho.com/api/scam/api-key?address=', res['content'])

    def test_unknown_key_is_redirected_away_from_the_api(self):
        res = live_fetch(f'https://www.bitcoinwhoswho.com/api/scam/invalid-key?address={ADDRESS}')
        self.assertEqual('200', res['code'])
        self.assertNotIn('/api/', res['realurl'])

    def test_scam_shape_with_key(self):
        # Free keys allow 1 call per day
        res = live_fetch(f'https://www.bitcoinwhoswho.com/api/scam/{live_key("BITCOINWHOSWHO")}?address={ADDRESS}')
        self.assertEqual('200', res['code'])
        self.assertIn('/api/scam/', res['realurl'])
        self.assertIsInstance(json.loads(res['content']).get('scams'), list)
