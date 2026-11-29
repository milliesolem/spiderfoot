import json
import unittest

from test.live.conftest import live_fetch


class TestLiveUrlscan(unittest.TestCase):
    """urlscan.io search API, unauthenticated, as parsed by sfp_urlscan."""

    def test_search_domain_returns_results_with_page_and_task(self):
        res = live_fetch('https://urlscan.io/api/v1/search/?q=domain%3Aexample.com&size=5')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIsInstance(data.get('results'), list)
        self.assertTrue(data['results'])
        for result in data['results']:
            self.assertIsInstance(result.get('page'), dict)
            self.assertIsInstance(result.get('task'), dict)
            self.assertIn('domain', result['page'])
            self.assertIn('url', result['task'])
        pages = [r['page'] for r in data['results']]
        self.assertTrue(any(p.get('asn', '').startswith('AS') for p in pages))
        self.assertTrue(any('server' in p for p in pages))
        self.assertTrue(any('country' in p for p in pages))
