import json
import unittest
import urllib.parse

from test.live.conftest import live_fetch

API = 'https://api.gleif.org/api/v1/'
HEADERS = {'Accept': 'application/vnd.api+json'}
GLEIF_LEI = '506700GE1G29325QX363'


class TestLiveGleif(unittest.TestCase):
    """The GLEIF API endpoints sfp_gleif calls still answer as parsed."""

    def test_autocompletions_shape(self):
        q = urllib.parse.urlencode({'q': 'Global Legal Entity Identifier Foundation', 'field': 'fulltext'})
        res = live_fetch(API + 'autocompletions?' + q, headers=HEADERS)
        if res['code'] == '429':
            self.skipTest('GLEIF rate limit reached')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])['data']
        hit = next(d for d in data if d['attributes']['value'] == 'Global Legal Entity Identifier Foundation')
        self.assertEqual(GLEIF_LEI, hit['relationships']['lei-records']['data']['id'])

    def test_lei_record_shape(self):
        res = live_fetch(API + 'lei-records/' + GLEIF_LEI, headers=HEADERS)
        if res['code'] == '429':
            self.skipTest('GLEIF rate limit reached')
        self.assertEqual('200', res['code'])
        entity = json.loads(res['content'])['data']['attributes']['entity']
        self.assertEqual('Global Legal Entity Identifier Foundation', entity['legalName']['name'])
        for key in ('legalAddress', 'headquartersAddress'):
            address = entity[key]
            self.assertIsInstance(address['addressLines'], list)
            for field in ('city', 'region', 'country', 'postalCode'):
                self.assertIn(field, address)

    def test_unknown_lei_is_404(self):
        res = live_fetch(API + 'lei-records/00000000000000000000', headers=HEADERS)
        if res['code'] == '429':
            self.skipTest('GLEIF rate limit reached')
        self.assertEqual('404', res['code'])
        self.assertIn('errors', json.loads(res['content']))
