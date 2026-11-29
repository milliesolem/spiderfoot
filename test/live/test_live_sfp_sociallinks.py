import json
import os
import unittest

from test.live.conftest import live_fetch, live_key

# Social Links issues each API key for its own API domain (the module's
# api_domain option). An unset CI secret arrives as an empty string.
DOMAIN = os.environ.get('SF_SOCIALLINKS_DOMAIN') or 'osint.rest'


class TestLiveSocialLinks(unittest.TestCase):
    """sfp_sociallinks calls https://<api_domain>/api/<method> with an Authorization header."""

    def test_api_answers_with_json_401_without_key(self):
        res = live_fetch(f'https://{DOMAIN}/api/telegram/user_by_alias?query=telegram', headers={'Accept': 'application/json'})
        self.assertEqual('401', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('error', data['status'])
        self.assertEqual(401, data['code'])

    def test_stats_with_key(self):
        # Quick start check from https://sl-api-docs.readthedocs.io/en/latest/quick-start.html
        key = live_key('SOCIALLINKS')
        res = live_fetch(f'https://{DOMAIN}/api/stats', headers={'Accept': 'application/json', 'Authorization': key})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('plan', data)
        self.assertIn('points', data)
