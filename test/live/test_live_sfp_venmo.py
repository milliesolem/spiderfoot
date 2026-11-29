import json
import unittest

from test.live.conftest import live_fetch


class TestLiveVenmo(unittest.TestCase):
    """sfp_venmo reads data.display_name / first_name / last_name / identity_type."""

    def test_public_user_record_shape(self):
        # "venmo" is Venmo's own business account.
        res = live_fetch('https://api.venmo.com/v1/users/venmo')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])['data']
        for key in ('username', 'display_name', 'first_name', 'last_name', 'identity_type'):
            self.assertIn(key, data)
        self.assertEqual('venmo', data['username'])

    def test_unknown_user_error_shape(self):
        res = live_fetch('https://api.venmo.com/v1/users/qzxv-nonexistent-sf-9931')
        self.assertEqual('400', res['code'])
        self.assertIn('error', json.loads(res['content']))
