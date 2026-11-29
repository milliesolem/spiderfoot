import re
import unittest

from test.live.conftest import live_fetch

API = 'https://www.googletagmanager.com/gtm.js?id='


class TestLiveGoogleTagManager(unittest.TestCase):
    """gtm.js still opens with the container configuration sfp_google_tag_manager parses."""

    def test_container_shape(self):
        # Mozilla's public www.mozilla.org container
        res = live_fetch(API + 'GTM-MW3R8V')
        self.assertEqual('200', res['code'])
        content = res['content']
        start = content.find('"resource"')
        self.assertGreater(start, 0)
        # The module cuts the owner's configuration at the next top-level key
        end = re.compile(r',\s*"(?:runtime|blob)"\s*:').search(content, start)
        self.assertIsNotNone(end)
        config = content[start:end.start()]
        self.assertIn('"macros"', config)
        self.assertIn('"predicates"', config)
        self.assertIn('"arg1"', config)
        self.assertIn('mozilla.org', config)

    def test_unknown_container_is_empty(self):
        res = live_fetch(API + 'GTM-ZZZZZZZZZZ')
        self.assertEqual('200', res['code'])
        content = res['content']
        start = content.find('"resource"')
        end = content.find('"blob"', start)
        self.assertGreater(end, start)
        self.assertIn('"tags":[]', content[start:end])
