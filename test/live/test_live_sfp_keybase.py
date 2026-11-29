import json
import unittest

from test.live.conftest import live_fetch

LOOKUP = 'https://keybase.io/_/api/1.0/user/lookup.json?'
FIELDS = 'fields=basics%2Cprofile%2Cproofs_summary%2Ccryptocurrency_addresses%2Cpublic_keys'


class TestLiveKeybase(unittest.TestCase):
    """The Keybase user/lookup call still serves the user object sfp_keybase parses.

    The inputs are the sample queries from https://keybase.io/docs/api/1.0/call/user/lookup.
    """

    def lookup(self, query):
        res = live_fetch(LOOKUP + query + '&' + FIELDS, headers={'Accept': 'application/json'})
        self.assertEqual('200', res['code'])
        return json.loads(res['content'])

    def test_username_lookup_shape(self):
        data = self.lookup('usernames=chris')
        self.assertEqual(0, data['status']['code'])
        user = data['them'][0]
        self.assertEqual('chris', user['basics']['username'])
        self.assertIn('full_name', user['profile'])
        self.assertIn('location', user['profile'])
        proofs = user['proofs_summary']['all']
        self.assertTrue(all('proof_type' in p and 'service_url' in p for p in proofs))
        self.assertIn('address', user['cryptocurrency_addresses']['bitcoin'][0])
        self.assertIn('-----BEGIN PGP PUBLIC KEY BLOCK-----', user['public_keys']['primary']['bundle'])

    def test_domain_lookup_returns_users(self):
        data = self.lookup('domain=chriscoyne.com')
        self.assertEqual(0, data['status']['code'])
        self.assertIn('chris', [u['basics']['username'] for u in data['them'] if u])

    def test_unknown_username_is_null(self):
        data = self.lookup('usernames=keybase')
        self.assertEqual(0, data['status']['code'])
        self.assertEqual([None], data['them'])
