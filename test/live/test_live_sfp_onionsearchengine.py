import re
import unittest

from modules.sfp_onionsearchengine import RESULT_LINK
from test.live.conftest import live_fetch


class TestLiveOnionsearchengine(unittest.TestCase):
    """onionsearchengine.com results pages, as sfp_onionsearchengine reads them."""

    def test_search_returns_result_items_and_pagination(self):
        res = live_fetch('https://onionsearchengine.com/search.php?q=%22torproject.org%22&page=1')
        self.assertEqual('200', res['code'])
        content = re.sub(r'<!--.*?-->', '', res['content'], flags=re.DOTALL)
        self.assertIn('results-container', content)
        links = RESULT_LINK.findall(content)
        self.assertTrue(links)
        self.assertTrue(all('.onion' in link for link in links))
        self.assertIn('aria-label="Next page"', content)
