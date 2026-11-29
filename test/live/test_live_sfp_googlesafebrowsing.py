import json
import unittest

from test.live.conftest import live_fetch, live_key

URL = 'https://safebrowsing.googleapis.com/v4/threatMatches:find?key={}'


def payload(url):
    return json.dumps({
        'client': {'clientId': 'SpiderFoot', 'clientVersion': '4.0'},
        'threatInfo': {
            'threatTypes': ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            'platformTypes': ['ANY_PLATFORM'],
            'threatEntryTypes': ['URL'],
            'threatEntries': [{'url': url}],
        },
    })


class TestLiveGoogleSafeBrowsing(unittest.TestCase):
    """Safe Browsing v4 Lookup API, as used by sfp_googlesafebrowsing."""

    def test_invalid_key_is_reported_as_400_invalid_argument(self):
        res = live_fetch(URL.format('invalid'), postData=payload('example.com'),
                         headers={'Content-Type': 'application/json'})
        self.assertEqual('400', res['code'])
        error = json.loads(res['content'])['error']
        self.assertEqual('INVALID_ARGUMENT', error['status'])
        self.assertIn('API key', error['message'])

    def test_lookup_of_clean_host_returns_empty_object(self):
        key = live_key('GOOGLESAFEBROWSING')
        res = live_fetch(URL.format(key), postData=payload('www.google.com'),
                         headers={'Content-Type': 'application/json'})
        self.assertEqual('200', res['code'])
        self.assertEqual({}, json.loads(res['content']))

    def test_lookup_of_test_url_returns_matches(self):
        key = live_key('GOOGLESAFEBROWSING')
        # Google's documented Safe Browsing test page
        res = live_fetch(URL.format(key), postData=payload('http://testsafebrowsing.appspot.com/s/malware.html'),
                         headers={'Content-Type': 'application/json'})
        self.assertEqual('200', res['code'])
        matches = json.loads(res['content']).get('matches')
        self.assertTrue(matches)
        self.assertIn('threatType', matches[0])
