"""Live check for sfp_dnsdumpster.

The module reads the HTMX search form on https://dnsdumpster.com/ (its
hx-post URL and hx-headers), posts target=<domain> to it and takes host names
from the first cell of each row of the returned tables.
"""

import unittest

from modules.sfp_dnsdumpster import sfp_dnsdumpster
from test.live.conftest import live_fetch


class TestLiveDnsDumpster(unittest.TestCase):

    def test_search_form_and_results(self):
        module = sfp_dnsdumpster()
        home = live_fetch('https://dnsdumpster.com/')
        self.assertEqual('200', home['code'])
        posturl, headers = module.parseSearchForm(home['content'])
        self.assertEqual('https://dnsdumpster.com/htmld/', posturl)
        self.assertIn('Authorization', headers)

        headers.update({'Origin': 'https://dnsdumpster.com', 'Referer': 'https://dnsdumpster.com/', 'HX-Request': 'true'})
        res = live_fetch(posturl, postData={'target': 'spiderfoot.net'}, headers=headers)
        self.assertEqual('200', res['code'])
        self.assertIn('A Records', res['content'])
        self.assertTrue(module.parseHosts(res['content'], 'spiderfoot.net'))
