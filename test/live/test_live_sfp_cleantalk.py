import json
import unittest

from test.live.conftest import live_fetch, live_key


class TestLiveCleantalk(unittest.TestCase):
    """CleanTalk spam_check API, as parsed by sfp_cleantalk.parseApiResponse().

    Without a key the API answers {"error_message", "error_no": 6}; with
    SF_KEY_CLEANTALK a lookup answers {"data": {<record>: {"appears": 0|1}}}.
    """

    def test_unknown_key_error_shape(self):
        res = live_fetch('https://api.cleantalk.org/?method_name=spam_check&auth_key=&ip=8.8.8.8')
        data = json.loads(res['content'])
        self.assertEqual(6, data['error_no'])
        self.assertIn('error_message', data)

    def test_ip_lookup_with_key(self):
        key = live_key('CLEANTALK')
        res = live_fetch(f'https://api.cleantalk.org/?method_name=spam_check&auth_key={key}&ip=8.8.8.8')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('appears', data['data']['8.8.8.8'])
