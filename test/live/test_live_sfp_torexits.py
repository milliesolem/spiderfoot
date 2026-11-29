import json
import unittest

from test.live.conftest import live_fetch

EXITS = 'https://onionoo.torproject.org/details?search=flag:exit&fields=or_addresses,exit_addresses'


class TestLiveTorexits(unittest.TestCase):
    """Onionoo still answers the exit relay search with or_addresses/exit_addresses per relay."""

    def test_exit_relay_addresses_shape(self):
        res = live_fetch(EXITS, timeout=60)
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        relays = data['relays']
        self.assertGreater(len(relays), 500)
        self.assertTrue(all('or_addresses' in relay for relay in relays))
        self.assertTrue(any(relay.get('exit_addresses') for relay in relays))
        self.assertTrue(any(addr.startswith('[') for relay in relays for addr in relay['or_addresses']),
                        'no bracketed IPv6 OR addresses any more')
        # the fields filter is honoured, so the download stays small
        self.assertLessEqual({key for relay in relays for key in relay}, {'or_addresses', 'exit_addresses'})
