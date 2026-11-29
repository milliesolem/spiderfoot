import json
import unittest

from test.live.conftest import live_fetch, live_key

URL = 'https://api.nameapi.org/rest/v5.3/email/disposableemailaddressdetector?apiKey={key}&emailAddress=test%40mailinator.com'


class TestLiveNameapi(unittest.TestCase):
    """NameAPI's v5.3 disposable email address detector still exists."""

    def test_unknown_key_is_rejected_with_json_fault(self):
        res = live_fetch(URL.format(key='32d21aa5071d7463ef6064c07ea98cb2-user1'))
        self.assertEqual('401', res['code'])
        self.assertEqual('AccessDenied', json.loads(res['content'])['faultCause'])

    def test_detector_shape(self):
        key = live_key('NAMEAPI')
        res = live_fetch(URL.format(key=key))
        self.assertEqual('200', res['code'])
        self.assertIn(json.loads(res['content'])['disposable'], ['YES', 'NO', 'UNKNOWN'])
