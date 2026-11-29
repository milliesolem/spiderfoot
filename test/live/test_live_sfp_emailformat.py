import re
import unittest

from modules.sfp_emailformat import sfp_emailformat
from test.live.conftest import live_fetch


class TestLiveEmailformat(unittest.TestCase):
    """email-format.com still lists addresses, Cloudflare-obfuscated, in table#domain_address_container."""

    def test_domain_page_lists_obfuscated_addresses(self):
        res = live_fetch('https://www.email-format.com/d/example.com/')
        self.assertEqual('200', res['code'])
        self.assertIn('/d/example.com/', res['realurl'])
        # extractEmails() reads only this table, so the "e.g." format samples stay out.
        self.assertIn('id="domain_address_container"', res['content'])
        body = res['content'][res['content'].index('id="domain_address_container"'):]
        encoded = re.findall(r'data-cfemail="([0-9a-f]+)"', body)
        self.assertTrue(encoded)
        self.assertTrue(sfp_emailformat.decodeCfEmail(encoded[0]).endswith('@example.com'))

    def test_unknown_domain_redirects_to_home_page(self):
        res = live_fetch('https://www.email-format.com/d/no-such-domain-spiderfoot-live-check.net/')
        self.assertEqual('200', res['code'])
        self.assertNotIn('/d/', res['realurl'])
