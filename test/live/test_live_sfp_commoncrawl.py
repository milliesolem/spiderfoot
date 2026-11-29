import json
import re
import time
import unittest

from test.live.conftest import live_fetch


def transient(res):
    # The index server answers 502 when overloaded, and 400 "Error: ('Connection aborted.', ...)"
    # when it fails to read its own index files; neither is a format change.
    if res['code'] in ['502', '503', '504']:
        return True
    return res['code'] == '400' and (res['content'] or '').startswith('Error:')


class TestLiveCommoncrawl(unittest.TestCase):
    """CommonCrawl index list and CDX API, as parsed by sfp_commoncrawl."""

    def fetch(self, url):
        for _attempt in range(3):
            res = live_fetch(url, timeout=90)
            if not transient(res):
                return res
            time.sleep(3)
        raise unittest.SkipTest(f"CommonCrawl index server is failing transiently (HTTP {res['code']})")

    def latest_index(self):
        res = self.fetch('https://index.commoncrawl.org/collinfo.json')
        self.assertEqual('200', res['code'])
        collections = json.loads(res['content'])
        ids = [c['id'] for c in collections if re.match(r'^CC-MAIN-\d{4}-\d{2}$', c.get('id', ''))]
        self.assertGreaterEqual(len(ids), 6)
        return sorted(ids, reverse=True)[0]

    def test_cdx_query_returns_ndjson_captures(self):
        index = self.latest_index()
        res = self.fetch(f'https://index.commoncrawl.org/{index}-index?url=spiderfoot.net/*&output=json')
        if res['code'] == '404':
            self.skipTest(f'{index} holds no captures for spiderfoot.net')
        self.assertEqual('200', res['code'])
        lines = [json.loads(line) for line in res['content'].splitlines() if line.strip()]
        self.assertTrue(lines)
        for capture in lines:
            self.assertIn('url', capture)

    def test_no_captures_is_a_404_message(self):
        index = self.latest_index()
        res = self.fetch(f'https://index.commoncrawl.org/{index}-index?url=nonexistent-host-zz9.spiderfoot.net/*&output=json')
        self.assertEqual('404', res['code'])
        self.assertIn('No Captures found', json.loads(res['content'])['message'])
