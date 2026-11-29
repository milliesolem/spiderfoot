import unittest
import urllib.parse

from test.live.conftest import live_fetch

LIST = 'http://vxvault.net/URL_List.php'


class TestLiveVxvault(unittest.TestCase):
    """VX Vault still serves its last-100 malware URL list as one URL per line inside <pre>."""

    def test_url_list_shape(self):
        res = live_fetch(LIST)
        self.assertEqual('200', res['code'])
        content = res['content']
        self.assertIn('<pre>', content)
        self.assertIn('VX Vault last 100 Links', content)
        urls = [line.strip() for line in content.split('\n') if line.strip().startswith('http')]
        self.assertGreater(len(urls), 50)
        self.assertTrue(all(urllib.parse.urlsplit(url).hostname for url in urls))
