import json
import unittest

from test.live.conftest import live_fetch, live_key

SEARCH = ('https://api.wigle.net/api/v2/network/search?latrange1=51.4907&latrange2=51.5107'
          '&longrange1=-0.1346&longrange2=-0.1146&closestLat=51.5007&closestLong=-0.1246')


class TestLiveWigle(unittest.TestCase):
    """The WiGLE v2 network search sfp_wigle calls still exists with the parameters it sends."""

    def test_search_requires_basic_auth(self):
        res = live_fetch(SEARCH, headers={'Accept': 'application/json'})
        self.assertEqual('401', res['code'])
        self.assertIn('Not Authorized', res['content'])

    def test_swagger_documents_search_parameters_and_fields(self):
        res = live_fetch('https://api.wigle.net/swagger.json')
        self.assertEqual('200', res['code'])
        spec = json.loads(res['content'])
        search = spec['paths']['/api/v2/network/search']['get']
        params = {p['name']: p for p in search['parameters']}
        for name in ('latrange1', 'latrange2', 'longrange1', 'longrange2', 'closestLat', 'closestLong', 'lastupdt'):
            self.assertIn(name, params)
        # The reason the module never sends onlymine
        self.assertIn('leave unset', params['onlymine']['description'])
        self.assertIn('429', search['responses'])
        self.assertIn('basic', spec['securityDefinitions'])
        network = spec['definitions']['WiFiNetwork']['properties']
        self.assertIn('ssid', network)
        self.assertIn('netid', network)
        self.assertIn('results', spec['definitions']['NetSearchResponse']['properties'])

    def test_search_shape_with_key(self):
        key = live_key('WIGLE')
        res = live_fetch(SEARCH, headers={'Accept': 'application/json', 'Authorization': f'Basic {key}'})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertTrue(data['success'])
        self.assertIsInstance(data['results'], list)
