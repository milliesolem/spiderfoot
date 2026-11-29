import unittest

from modules.sfp_wikileaks import sfp_wikileaks
from test.live.conftest import live_fetch

SEARCH = ('https://search.wikileaks.org/?query=%22stratfor.com%22&released_date_start='
          '&include_external_sources=True&new_search=True&order_by=most_relevant')


class TestLiveWikileaks(unittest.TestCase):
    """sfp_wikileaks parses <div class="result"> blocks (h4 link, excerpt, leak-label) and the pager."""

    def test_search_results_markup(self):
        res = live_fetch(SEARCH)
        self.assertEqual('200', res['code'])
        self.assertIn('<div class="result">', res['content'])
        self.assertIn('<div class="excerpt">', res['content'])
        self.assertIn('<li class="next"><a href="', res['content'])

        results, has_next = sfp_wikileaks().parseResults(res['content'])
        self.assertEqual(20, len(results))
        self.assertTrue(has_next)
        url, title, leak, excerpt = results[0]
        self.assertTrue(url.startswith('https://wikileaks.org/'))
        self.assertTrue(title and leak and excerpt)

    def test_last_page_has_no_next_link(self):
        res = live_fetch(SEARCH + '&page=50')
        self.assertEqual('200', res['code'])
        self.assertIn('class="next disabled"', res['content'])
        self.assertFalse(sfp_wikileaks().parseResults(res['content'])[1])
