import json
import unittest
import urllib.parse

from test.live.conftest import live_fetch, live_key

API = 'https://maps.googleapis.com/maps/api/geocode/json?'


class TestLiveGoogleMaps(unittest.TestCase):
    """The Geocoding API v3 endpoint sfp_googlemaps calls still answers as parsed."""

    def test_invalid_key_is_request_denied(self):
        # Without a valid key Google answers HTTP 200 with status REQUEST_DENIED,
        # which the module treats as fatal.
        res = live_fetch(API + urllib.parse.urlencode({'address': '1600 Amphitheatre Parkway', 'key': 'invalid'}))
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('REQUEST_DENIED', data['status'])
        self.assertEqual([], data['results'])
        self.assertIn('error_message', data)

    def test_geocode_shape(self):
        key = live_key('GOOGLEMAPS')
        res = live_fetch(API + urllib.parse.urlencode({'address': '1600 Amphitheatre Parkway, Mountain View, CA',
                                                       'key': key}))
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('OK', data['status'])
        result = data['results'][0]
        self.assertIn('Mountain View', result['formatted_address'])
        self.assertIsInstance(result['geometry']['location']['lat'], float)
        self.assertIsInstance(result['geometry']['location']['lng'], float)
