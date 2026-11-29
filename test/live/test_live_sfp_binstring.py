"""Live check for sfp_binstring.

sfp_binstring fetches binary files from the target's web site with content
encoding disabled and scans the raw bytes for printable strings. This checks
that fetchUrl still hands it raw bytes for a stable public binary (the GIF in
SpiderFoot's own upstream repository, also used as the offline fixture).
"""

import unittest

from modules.sfp_binstring import sfp_binstring
from sflib import SpiderFoot
from test.live.conftest import live_fetch

GIF_URL = 'https://raw.githubusercontent.com/smicallef/spiderfoot/master/spiderfoot/static/img/loader.gif'


class TestLiveBinstring(unittest.TestCase):

    def test_binary_file_is_returned_as_bytes(self):
        res = live_fetch(GIF_URL, disableContentEncoding=True, sizeLimit=1000000, verify=False)
        self.assertEqual('200', res['code'])
        self.assertTrue(res['headers']['content-type'].startswith('image/'))
        self.assertIsInstance(res['content'], bytes)
        self.assertTrue(res['content'].startswith(b'GIF89a'))

        module = sfp_binstring()
        module.opts = dict(module.opts)
        module.setup(SpiderFoot({'__logging': False}), {})
        self.assertIn('ajaxload.info', module.getStrings(res['content']))
