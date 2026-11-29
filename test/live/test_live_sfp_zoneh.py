import re
import unittest

from test.live.conftest import live_fetch

FEED = 'https://www.zone-h.org/rss/specialdefacements'
ITEM = re.compile(r"<title><\!\[CDATA\[(.[^\]]*)\]\]></title>\s+<link><\!\[CDATA\[(.[^\]]*)\]\]></link>")


class TestLiveZoneh(unittest.TestCase):
    """zone-h.org still serves the special defacements RSS items sfp_zoneh parses."""

    def test_feed_items_have_cdata_title_and_mirror_link(self):
        res = live_fetch(FEED)
        self.assertEqual('200', res['code'])
        self.assertIn('Zone-H.org Special Defacements', res['content'])
        items = ITEM.findall(res['content'])
        self.assertTrue(items)
        for _title, link in items:
            self.assertRegex(link, r'^https?://www\.zone-h\.org/mirror/id/\d+$')
