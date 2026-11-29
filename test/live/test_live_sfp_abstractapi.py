import json
import time
import unittest

from test.live.conftest import live_fetch, live_key

ENDPOINTS = {
    'company': 'https://companyenrichment.abstractapi.com/v2/?api_key={key}&domain=airbnb.com',
    'phone': 'https://phonevalidation.abstractapi.com/v1/?api_key={key}&phone=14152007986',
    'ipgeo': 'https://ipgeolocation.abstractapi.com/v1/?api_key={key}&ip_address=8.8.8.8',
}


class TestLiveAbstractapi(unittest.TestCase):
    """The three AbstractAPI endpoints sfp_abstractapi calls still exist."""

    def test_endpoints_reject_bad_key_with_json_401(self):
        for name, url in ENDPOINTS.items():
            with self.subTest(endpoint=name):
                # Even unauthenticated calls count against the 1 request/second limit.
                time.sleep(1.5)
                res = live_fetch(url.format(key='invalid'))
                self.assertEqual('401', res['code'])
                self.assertEqual('unauthorized', json.loads(res['content'])['error']['code'])

    def test_company_enrichment_v2_shape(self):
        key = live_key('ABSTRACTAPI_COMPANY')
        res = live_fetch(ENDPOINTS['company'].format(key=key))
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ('company_name', 'city', 'country', 'linkedin_url'):
            self.assertIn(field, data)

    def test_phone_validation_shape(self):
        key = live_key('ABSTRACTAPI_PHONE')
        res = live_fetch(ENDPOINTS['phone'].format(key=key))
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ('valid', 'carrier', 'location', 'country'):
            self.assertIn(field, data)
        self.assertIn('name', data['country'])

    def test_ip_geolocation_shape(self):
        key = live_key('ABSTRACTAPI_IPGEO')
        res = live_fetch(ENDPOINTS['ipgeo'].format(key=key))
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ('city', 'region', 'country', 'latitude', 'longitude'):
            self.assertIn(field, data)
