import json
import unittest
import urllib.parse

from test.live.conftest import live_fetch, live_key

API = 'https://api.opencorporates.com/v0.4/'


class TestLiveOpenCorporates(unittest.TestCase):
    """The OpenCorporates API endpoints sfp_opencorporates calls still answer as parsed."""

    def test_requests_without_token_are_401(self):
        res = live_fetch(API + 'companies/search?q=BP+P.L.C.*&format=json&order=score')
        self.assertEqual('401', res['code'])
        self.assertIn('message', json.loads(res['content'])['error'])

    def test_search_and_company_shape(self):
        key = live_key('OPENCORPORATES')
        q = urllib.parse.urlencode({'q': 'BP P.L.C.*', 'format': 'json', 'order': 'score', 'api_token': key})
        res = live_fetch(API + 'companies/search?' + q, timeout=60)
        self.assertEqual('200', res['code'])
        companies = json.loads(res['content'])['results']['companies']
        company = next(c['company'] for c in companies if c['company']['name'] == 'BP P.L.C.')
        for field in ('jurisdiction_code', 'company_number', 'registered_address_in_full', 'previous_names'):
            self.assertIn(field, company)

        res = live_fetch(API + f"companies/{company['jurisdiction_code']}/{company['company_number']}?api_token={key}",
                         timeout=60)
        self.assertEqual('200', res['code'])
        details = json.loads(res['content'])['results']['company']
        self.assertIn('officers', details)
        if details['officers']:
            self.assertIn('name', details['officers'][0]['officer'])
