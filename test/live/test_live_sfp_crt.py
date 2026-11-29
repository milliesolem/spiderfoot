import json
import unittest

from test.live.conftest import live_fetch


class TestLiveCrt(unittest.TestCase):
    """crt.sh JSON search and certificate download, as parsed by sfp_crt."""

    def fetch(self, url):
        res = live_fetch(url, timeout=90)
        # crt.sh is regularly overloaded; a gateway error is not a format change.
        if res['code'] in ['502', '503', '504']:
            self.skipTest(f"crt.sh is overloaded (HTTP {res['code']})")
        return res

    def test_wildcard_search_and_certificate_download(self):
        res = self.fetch('https://crt.sh/?q=%25.spiderfoot.net&output=json')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIsInstance(data, list)
        self.assertTrue(data)
        for entry in data:
            for field in ['id', 'name_value', 'serial_number']:
                self.assertIn(field, entry)
        names = {n for entry in data for n in entry['name_value'].split('\n')}
        self.assertIn('www.spiderfoot.net', names)

        res = self.fetch(f"https://crt.sh/?d={data[0]['id']}")
        self.assertEqual('200', res['code'])
        self.assertTrue(res['content'].startswith('-----BEGIN CERTIFICATE-----'))
