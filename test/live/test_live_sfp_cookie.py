"""Live check for sfp_cookie.

sfp_cookie reads the cookies a site sets from the WEBSERVER_HTTPHEADERS that
sfp_spider builds from fetchUrl's response headers: a lower-cased
"set-cookie" key holding every cookie, joined with ", ". This checks that
shape against a stable public site that always sets anonymous cookies.
"""

import unittest

from modules.sfp_cookie import sfp_cookie
from test.live.conftest import live_fetch


class TestLiveCookie(unittest.TestCase):

    def test_set_cookie_header_shape(self):
        res = live_fetch('https://github.com/')
        self.assertEqual('200', res['code'])
        self.assertIn('set-cookie', res['headers'])
        self.assertNotIn('Set-Cookie', res['headers'])

        cookies = sfp_cookie.cookiesFromHeaders(res['headers'])
        self.assertGreaterEqual(len(cookies), 2)
        self.assertTrue(any(c.startswith('_octo=') for c in cookies), cookies)
        self.assertTrue(all('=' in c.split(';')[0] for c in cookies), cookies)
