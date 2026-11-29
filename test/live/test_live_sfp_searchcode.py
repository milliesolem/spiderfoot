import json
import unittest

from test.live.conftest import live_fetch

API = 'https://api.searchcode.com/api/v1/code_search?client=spiderfoot'


def search(repository, query):
    return live_fetch(API, timeout=60, headers={'Content-Type': 'application/json', 'Accept': 'application/json'},
                      postData=json.dumps({'repository': repository, 'query': query, 'snippet_mode': 'grep',
                                           'context_lines': 0, 'max_results': 5, 'max_matches_per_file': 5}))


class TestLiveSearchcode(unittest.TestCase):
    """sfp_searchcode reads results[].file and results[].matches[].content, plus has_more and error.code."""

    def test_code_search_shape(self):
        res = search('https://github.com/smicallef/spiderfoot', '"spiderfoot.net"')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('has_more', data)
        self.assertTrue(data['results'])
        result = data['results'][0]
        self.assertIsInstance(result['file'], str)
        self.assertIn('spiderfoot.net', result['matches'][0]['content'].lower())

    def test_unknown_repository_error_shape(self):
        res = search('https://github.com/qzxv-nonexistent-sf/none', '"spiderfoot.net"')
        self.assertEqual('404', res['code'])
        self.assertEqual('repo_not_found', json.loads(res['content'])['error']['code'])

    def test_old_global_endpoint_is_gone(self):
        res = live_fetch('https://searchcode.com/api/codesearch_I/?q=spiderfoot.net&p=0&per_page=100')
        self.assertEqual('404', res['code'])
