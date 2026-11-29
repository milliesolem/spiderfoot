import unittest

from modules.sfp_quad9 import sfp_quad9
from sflib import SpiderFoot
from test.live.conftest import live_fetch


class TestLiveQuad9(unittest.TestCase):
    """Quad9, as queried by sfp_quad9.

    Quad9 blocks by answering a made-up NXDOMAIN without an SOA record;
    query() returns False for that, and None for a real NXDOMAIN (which
    carries the SOA of the enclosing zone). malware.wicar.org is the WICAR
    malware test site.
    """

    def module(self):
        module = sfp_quad9()
        module.setup(SpiderFoot({'_debug': False, '__logging': False}), dict())
        return module

    def test_malware_test_site_exists_but_is_blocked(self):
        sf = SpiderFoot({'_debug': False, '__logging': False})
        self.assertTrue(sf.resolveHost('malware.wicar.org'))
        self.assertIs(False, self.module().query('malware.wicar.org'))

    def test_name_missing_from_public_dns_is_not_a_block(self):
        self.assertIsNone(self.module().query('sf-live-check-nonexistent.spiderfoot.net'))

    def test_unblocked_host_resolves(self):
        module = self.module()
        self.assertIs(True, module.query('example.com'))
        self.assertIs(True, module.query('example.com', 'AAAA'))

    def test_result_page_linked_from_events_still_served(self):
        res = live_fetch('https://quad9.net/result/?url=malware.wicar.org')
        self.assertEqual('200', res['code'])
        self.assertIn('Quad9', res['content'])
