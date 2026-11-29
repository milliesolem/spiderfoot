import json
import os
import unittest

from test.live.conftest import live_fetch

API = 'https://api.gravatar.com/v3/profiles/'


def headers():
    hdrs = {'Accept': 'application/json'}
    if os.environ.get('SF_KEY_GRAVATAR'):
        hdrs['Authorization'] = f"Bearer {os.environ['SF_KEY_GRAVATAR']}"
    return hdrs


class TestLiveGravatar(unittest.TestCase):
    """The Gravatar v3 profile endpoint sfp_gravatar calls still answers as parsed."""

    def test_profile_shape(self):
        # The identifier may be a SHA256 hash or a profile slug; Automattic's own
        # profile is a stable public one.
        res = live_fetch(API + 'automattic', headers=headers())
        if res['code'] == '429':
            self.skipTest('Gravatar rate limit reached')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        for key in ('hash', 'display_name', 'profile_url', 'verified_accounts'):
            self.assertIn(key, data)
        self.assertEqual(64, len(data['hash']))
        self.assertEqual('https://gravatar.com/automattic', data['profile_url'])
        self.assertIsInstance(data['verified_accounts'], list)

    def test_unknown_hash_is_404(self):
        res = live_fetch(API + '0' * 64, headers=headers())
        if res['code'] == '429':
            self.skipTest('Gravatar rate limit reached')
        self.assertEqual('404', res['code'])
        self.assertIn('error', json.loads(res['content']))
