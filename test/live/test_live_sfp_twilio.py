import base64
import json
import unittest

from test.live.conftest import live_fetch, live_key

URL = 'https://lookups.twilio.com/v2/PhoneNumbers/%2B14159929960?Fields=caller_name'


def basic(user, password):
    return 'Basic ' + base64.b64encode(f'{user}:{password}'.encode()).decode()


class TestLiveTwilio(unittest.TestCase):
    """Twilio Lookup v2 with Fields=caller_name, as used by sfp_twilio.queryPhoneNumber().

    A bogus Account SID gets HTTP 401 with Twilio error code 20003.
    """

    def test_lookup_v2_endpoint_exists(self):
        res = live_fetch(URL, headers={'Authorization': basic('ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx', 'invalid')})
        self.assertEqual('401', res['code'])
        self.assertEqual(20003, json.loads(res['content'])['code'])

    def test_caller_name_response_shape(self):
        sid = live_key('TWILIO_SID')
        token = live_key('TWILIO_TOKEN')
        res = live_fetch(URL, headers={'Authorization': basic(sid, token)})
        self.assertEqual('200', res['code'])
        body = json.loads(res['content'])
        self.assertIn('valid', body)
        self.assertIn('caller_name', body['caller_name'])
        self.assertIn('caller_type', body['caller_name'])
