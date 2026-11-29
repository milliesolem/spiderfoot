import json
import unittest

from test.live.conftest import live_fetch, live_key

URL = 'https://apilayer.net/api/validate?number=14158586273&format=0&access_key={key}'


class TestLiveNumverify(unittest.TestCase):
    """apilayer.net/api/validate (numverify) still exists and reports errors in the body."""

    def test_bad_key_is_rejected_with_error_101(self):
        res = live_fetch(URL.format(key='invalid'))
        self.assertEqual('401', res['code'])
        self.assertEqual(101, json.loads(res['content'])['error']['code'])

    def test_validate_shape(self):
        key = live_key('NUMVERIFY')
        res = live_fetch(URL.format(key=key))
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ('valid', 'country_code', 'location', 'carrier'):
            self.assertIn(field, data)
