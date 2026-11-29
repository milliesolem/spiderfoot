"""Live checks for SpiderFoot's own network helpers: fetchUrl and the resolvers.

The offline tests in test/unit/test_spiderfoot.py answer these calls from
mocks (responses for fetchUrl, mocked socket lookups for the resolvers).
These run the same calls against the real services those mocks stand in
for: https://spiderfoot.net/ (a 301 redirect to a 200 page) and Cloudflare's
one.one.one.one (1.1.1.1, 1.0.0.1, 2606:4700:4700::1111 and ::1001). A
failure here means the network or one of those services changed, not
necessarily SpiderFoot.
"""
import unittest

from sflib import SpiderFoot
from spiderfoot.config import default_config

HOST = 'one.one.one.one'
IPV4 = {'1.1.1.1', '1.0.0.1'}
IPV6 = {'2606:4700:4700::1111', '2606:4700:4700::1001'}
SITE = 'https://spiderfoot.net/'


def _sf() -> SpiderFoot:
    return SpiderFoot({**default_config(), '_fetchtimeout': 20, '__logging': False})


class TestLiveSflibNetwork(unittest.TestCase):

    def test_fetchUrl_follows_the_redirect_to_a_page(self):
        res = _sf().fetchUrl(SITE, timeout=20)
        self.assertIsInstance(res, dict)
        self.assertEqual('200', res['code'])
        self.assertTrue(res['content'])
        self.assertEqual([SITE], res['history'])

    def test_fetchUrl_headOnly_reports_the_redirect(self):
        res = _sf().fetchUrl(SITE, headOnly=True, timeout=20)
        self.assertIsInstance(res, dict)
        self.assertEqual('301', res['code'])
        self.assertIsNone(res['content'])
        self.assertNotEqual(SITE, res['realurl'])

    def test_resolveHost(self):
        addrs = _sf().resolveHost(HOST)
        self.assertIsInstance(addrs, list)
        self.assertIn('1.1.1.1', addrs)
        self.assertLessEqual(set(addrs), IPV4)

    def test_resolveHost6(self):
        # Needs AAAA answers, not IPv6 connectivity
        addrs = _sf().resolveHost6(HOST)
        self.assertIsInstance(addrs, list)
        self.assertTrue(addrs)
        self.assertLessEqual(set(addrs), IPV6)

    def test_resolveIP(self):
        sf = _sf()
        for address in ('1.1.1.1', '2606:4700:4700::1001'):
            with self.subTest(address=address):
                addrs = sf.resolveIP(address)
                self.assertIsInstance(addrs, list)
                self.assertIn(HOST, addrs)

    def test_validateIP(self):
        sf = _sf()
        self.assertTrue(sf.validateIP(HOST, '1.1.1.1'))
        self.assertFalse(sf.validateIP(HOST, '192.0.2.1'))
