import json
import unittest

from test.live.conftest import live_fetch, live_key

URL = 'https://api.dehashed.com/v2/search'


def search(key, query):
    body = json.dumps({'query': query, 'page': 1, 'size': 1, 'wildcard': False, 'regex': False, 'de_dupe': True})
    headers = {'Accept': 'application/json', 'Content-Type': 'application/json', 'Dehashed-Api-Key': key}
    return live_fetch(URL, postData=body, headers=headers)


class TestLiveDehashed(unittest.TestCase):
    """sfp_dehashed uses the v2 search API; the v1 API is gone."""

    def test_v2_search_rejects_bad_key_with_json_error(self):
        res = search('invalid', 'email:test@example.com')
        self.assertEqual('403', res['code'])
        self.assertIn('error', json.loads(res['content']))

    def test_v1_search_is_retired(self):
        res = live_fetch('https://api.dehashed.com/search?query=email:test@example.com',
                         headers={'Accept': 'application/json'})
        self.assertEqual('404', res['code'])

    def test_v2_search_shape(self):
        key = live_key('DEHASHED')
        res = search(key, 'email_domain:example.com')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for field in ('entries', 'total', 'balance'):
            self.assertIn(field, data)
        if data['entries']:
            self.assertIsInstance(data['entries'][0]['email'], list)
            self.assertIn('database_name', data['entries'][0])
