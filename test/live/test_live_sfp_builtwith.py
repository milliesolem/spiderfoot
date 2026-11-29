import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://api.builtwith.com'


def body(res):
    # the official samples are served with a UTF-8 BOM
    return json.loads(res['content'].lstrip('\ufeff'))


class TestLiveBuiltwith(unittest.TestCase):
    """BuiltWith Domain API v26 and Relationships API rv5 still serve what sfp_builtwith parses."""

    def test_bad_key_is_error_code_minus_2(self):
        for path in ['v26/api.json?KEY=invalid&LOOKUP=spiderfoot.net',
                     'rv5/api.json?KEY=invalid&LOOKUP=spiderfoot.net&IP=yes&PAGE=1']:
            with self.subTest(path=path):
                res = live_fetch(f'{API}/{path}', useragent='SpiderFoot')
                self.assertEqual('200', res['code'])
                self.assertEqual(-2, body(res)['Errors'][0]['Code'])

    def test_relationships_sample_shape(self):
        res = live_fetch(f'{API}/samples/relationship_api_v5.json')
        self.assertEqual('200', res['code'])
        data = body(res)
        for field in ('Relationships', 'more_results', 'next_page'):
            self.assertIn(field, data)
        ident = data['Relationships'][0]['Identifiers'][0]
        for field in ('Type', 'Value', 'Last', 'Matches'):
            self.assertIn(field, ident)

    def test_domain_api_shape(self):
        key = live_key('BUILTWITH')
        res = live_fetch(f'{API}/v26/api.json?KEY={key}&LOOKUP=builtwith.com', useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        result = body(res)['Results'][0]
        self.assertIn('Meta', result)
        tech = result['Result']['Paths'][0]['Technologies'][0]
        self.assertIn('Name', tech)
        self.assertIn('LastDetected', tech)

    def test_relationships_api_shape(self):
        key = live_key('BUILTWITH')
        res = live_fetch(f'{API}/rv5/api.json?KEY={key}&LOOKUP=builtwith.com&IP=yes&PAGE=1', useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        self.assertIn('Relationships', body(res))
