import json
import unittest
import urllib.parse

from test.live.conftest import live_fetch, live_key

SEARCH = 'https://leak-lookup.com/api/search'


def search(key, query):
    return live_fetch(SEARCH, postData=urllib.parse.urlencode({'key': key, 'type': 'email_address', 'query': query}))


class TestLiveCitadel(unittest.TestCase):
    """The Leak-Lookup search API still answers in the shape sfp_citadel parses."""

    def test_invalid_key_error_shape(self):
        res = search('invalid', 'test@example.com')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('true', data['error'])
        self.assertEqual('INVALID API KEY', data['message'])

    def test_search_shape(self):
        key = live_key('LEAKLOOKUP')
        res = search(key, 'test@example.com')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('false', data['error'])
        self.assertIsInstance(data['message'], (dict, list))
