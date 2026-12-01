import json
import time
import unittest

from test.live.conftest import live_fetch

API = 'https://api.blockcypher.com/v1/{}/main/addrs/{}/balance'
# The Tor Project's Litecoin and Dogecoin donation addresses (donate.torproject.org/cryptocurrency)
LTC = 'MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs'
DOGE = 'DJwRnafcjDbzqWM5vsCphuyQuTc2QB3a8F'


class TestLiveBlockCypher(unittest.TestCase):
    """BlockCypher still answers the keyless balance query sfp_blockcypher parses.

    The free tier allows 3 requests per second and 100 per hour, so the checks
    run one after another in a single test.
    """

    def test_balance_shape_and_unknown_address(self):
        for chain, address in (('ltc', LTC), ('doge', DOGE)):
            with self.subTest(chain=chain):
                res = live_fetch(API.format(chain, address))
                self.assertEqual('200', res['code'])
                data = json.loads(res['content'])
                self.assertEqual(address, data['address'])
                self.assertIsInstance(data['final_balance'], int)
                # both have received more than 100 coins over the years
                self.assertGreater(data['total_received'], 100 * 10 ** 8)
            time.sleep(1)

        res = live_fetch(API.format('dash', 'notanaddress'))
        self.assertEqual('404', res['code'])
        self.assertIn('not found', json.loads(res['content'])['error'])
