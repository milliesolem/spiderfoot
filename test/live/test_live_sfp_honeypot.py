import unittest

from sflib import SpiderFoot
from test.live.conftest import live_fetch


class TestLiveHoneypot(unittest.TestCase):
    """Project Honey Pot http:BL DNS zone, as parsed by sfp_honeypot.

    The documented test addresses (127.1.1.x) answer for any access key, so
    this check needs no SF_KEY_HONEYPOT.
    """

    def test_test_address_answers_in_documented_format(self):
        sf = SpiderFoot({'_debug': False, '__logging': False})
        # 127.1.1.3 -> "Suspicious & Harvester", 1 day old, threat score 1.
        # Only addresses come back (the queried name, which carries the key, is not one).
        self.assertIn('127.1.1.3', sf.resolveHost('abcdefghijkl.3.1.1.127.dnsbl.httpbl.org'))

    def test_unlisted_address_does_not_resolve(self):
        sf = SpiderFoot({'_debug': False, '__logging': False})
        self.assertEqual([], sf.resolveHost('abcdefghijkl.4.4.8.8.dnsbl.httpbl.org'))

    def test_api_documentation_still_describes_octets(self):
        res = live_fetch('https://www.projecthoneypot.org/httpbl_api.php')
        self.assertEqual('200', res['code'])
        self.assertIn('dnsbl.httpbl.org', res['content'])
        self.assertIn('Comment Spammer', res['content'])
