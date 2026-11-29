import re
import unittest

from test.live.conftest import live_fetch


class TestLiveBotscout(unittest.TestCase):
    """https://botscout.com/test/, as parsed by sfp_botscout.parseApiResponse().

    Answers are "Y|IP|<count>" / "N|IP|0" (MAIL for e-mail addresses), and
    errors start with "! ". Keyless use is limited to 100 queries a day.
    """

    def test_ip_query_answer_shape(self):
        res = live_fetch('https://botscout.com/test/?ip=8.8.8.8&key=')
        self.assertEqual('200', res['code'])
        self.assertRegex(res['content'], r'^[YN]\|IP\|\d+$')

    def test_email_query_answer_shape(self):
        res = live_fetch('https://botscout.com/test/?mail=test%40example.com&key=')
        self.assertEqual('200', res['code'])
        self.assertTrue(re.match(r'^[YN]\|MAIL\|\d+$', res['content']), res['content'])

    def test_invalid_key_error_shape(self):
        res = live_fetch('https://botscout.com/test/?ip=8.8.8.8&key=invalidkey123')
        self.assertEqual('200', res['code'])
        self.assertTrue(res['content'].startswith('! '), res['content'])
