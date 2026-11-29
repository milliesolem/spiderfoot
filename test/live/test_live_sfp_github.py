import json
import os
import unittest

from test.live.conftest import live_fetch

HEADERS = {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'}
if os.environ.get('SF_KEY_GITHUB'):
    HEADERS['Authorization'] = f"Bearer {os.environ['SF_KEY_GITHUB']}"


class TestLiveGithub(unittest.TestCase):
    """The GitHub REST endpoints sfp_github calls still return the fields it reads.

    Unauthenticated search allows 10 requests a minute per IP; set SF_KEY_GITHUB
    to a token when running the live layer often.
    """

    def fetch(self, url):
        res = live_fetch(url, headers=HEADERS)
        # Only a real rate limit is a reason to skip; any other 403 is drift
        hdrs = res.get('headers') or {}
        if res['code'] in ('403', '429') and (hdrs.get('x-ratelimit-remaining') == '0' or 'retry-after' in hdrs):
            self.skipTest(f'GitHub rate limit reached ({res["code"]})')
        self.assertEqual('200', res['code'])
        return json.loads(res['content'])

    def test_rate_limit_headers_are_sent(self):
        # sfp_github waits for x-ratelimit-reset when x-ratelimit-remaining is 0
        res = live_fetch('https://api.github.com/rate_limit', headers=HEADERS)
        self.assertEqual('200', res['code'])
        for name in ('x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset'):
            self.assertIn(name, res['headers'])
        self.assertTrue(res['headers']['x-ratelimit-reset'].isdigit())

    def test_repository_search_shape(self):
        data = self.fetch('https://api.github.com/search/repositories?q=spiderfoot&per_page=100')
        self.assertIsInstance(data.get('items'), list)
        names = {item['full_name']: item for item in data['items']}
        self.assertIn('smicallef/spiderfoot', names)
        for key in ('name', 'html_url', 'description'):
            self.assertIn(key, names['smicallef/spiderfoot'])

    def test_user_search_and_repos_shape(self):
        data = self.fetch('https://api.github.com/search/users?q=parrotsec')
        users = {item['login']: item for item in data['items']}
        self.assertIn('ParrotSec', users)
        repos = self.fetch(users['ParrotSec']['repos_url'] + '?per_page=100')
        self.assertIsInstance(repos, list)
        self.assertTrue(all('name' in r and 'html_url' in r and 'description' in r for r in repos))

    def test_profile_shape(self):
        data = self.fetch('https://api.github.com/users/github')
        self.assertEqual('github', data.get('login'))
        for key in ('name', 'location', 'type'):
            self.assertIn(key, data)
