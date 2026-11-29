# Fixtures, real responses from https://keybase.io/_/api/1.0/user/lookup.json captured 2026-11-29.
# The inputs are the sample queries of the official docs (https://keybase.io/docs/api/1.0/call/user/lookup);
# user objects are trimmed to the fields the module reads (the PGP key bundle is kept whole).
#   fixtures/sfp_keybase/lookup_usernames_chris.json: ?usernames=chris&fields=basics,profile,proofs_summary,cryptocurrency_addresses,public_keys
#   fixtures/sfp_keybase/lookup_domain_chriscoyne.com.json: ?domain=chriscoyne.com (two accounts prove that domain)
#   fixtures/sfp_keybase/lookup_usernames_not_found.json: ?usernames=keybase (no such account: "them": [null])
#   fixtures/sfp_keybase/lookup_input_error.json: ?usernames=zz-no-such-user-sf-0000 (status code 100, INPUT_ERROR)
import json
import unittest

from modules.sfp_keybase import sfp_keybase
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

LOOKUP = r'keybase\.io/_/api/1\.0/user/lookup\.json\?'


class TestModuleKeybase(unittest.TestCase):

    def test_opts(self):
        module = sfp_keybase()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_keybase()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_keybase()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_keybase()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self):
        return ModuleHarness(sfp_keybase, self.default_options, opts=dict(self.default_options),
                             target_value='chriscoyne.com', target_type='INTERNET_NAME')

    def test_handleEvent_username_reports_profile_proofs_wallets_and_key(self):
        fixture = fixture_json('sfp_keybase/lookup_usernames_chris.json')
        with self.harness() as h:
            h.route(LOOKUP, json=fixture)
            username = h.event('USERNAME', 'chris')
            h.module.handleEvent(username)

            self.assertEqual(['https://keybase.io/_/api/1.0/user/lookup.json?usernames=chris'
                              '&fields=basics%2Cprofile%2Cproofs_summary%2Ccryptocurrency_addresses%2Cpublic_keys'], h.urls())
            self.assertEqual([], h.data('USERNAME'))
            self.assertEqual(fixture['them'][0], json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertEqual(['Possible full name: Chris Coyne'], h.data('RAW_RIR_DATA')[1:])
            self.assertEqual(['Maine'], h.data('GEOINFO'))
            self.assertEqual([
                'twitter: <SFURL>https://twitter.com/malgorithms</SFURL>',
                'github: <SFURL>https://github.com/malgorithms</SFURL>',
                'reddit: <SFURL>https://reddit.com/user/malgorithms</SFURL>',
                'hackernews: <SFURL>https://news.ycombinator.com/user?id=malgorithms</SFURL>',
                'dns: <SFURL>http://chriscoyne.com</SFURL>',
                'generic_web_site: <SFURL>https://chriscoyne.com</SFURL>',
            ], h.data('SOCIAL_MEDIA'))
            self.assertEqual(['3LKaAcHgUja3B3ZwfJjxVdqWbxd71pE6NK'], h.data('BITCOIN_ADDRESS'))

            # The primary key is also listed in pgp_public_keys; it is reported once, armoured
            keys = h.data('PGP_KEY')
            self.assertEqual(1, len(keys))
            self.assertTrue(keys[0].startswith('-----BEGIN PGP PUBLIC KEY BLOCK-----'))
            self.assertTrue(keys[0].endswith('-----END PGP PUBLIC KEY BLOCK-----'))
            self.assertEqual(fixture['them'][0]['public_keys']['primary']['bundle'].strip(), keys[0])

            # Everything hangs off the USERNAME event that was fed in
            self.assertTrue(all(e.sourceEvent is username for e in h.emitted()))

    def test_handleEvent_domain_creates_username_events_as_parents(self):
        with self.harness() as h:
            h.route(LOOKUP, json=fixture_json('sfp_keybase/lookup_domain_chriscoyne.com.json'))
            h.run('DOMAIN_NAME', 'chriscoyne.com')

            self.assertIn('domain=chriscoyne.com', h.urls()[0])
            self.assertEqual(['chris', 'chriscoyne'], h.data('USERNAME'))
            parents = {e.data: e for e in h.emitted('USERNAME')}
            self.assertEqual(['Maine', 'NYC & Maine'], h.data('GEOINFO'))
            self.assertIs(parents['chriscoyne'], h.emitted('GEOINFO')[1].sourceEvent)
            self.assertIn('Possible full name: Chris Coyne (Personal)', h.data('RAW_RIR_DATA'))
            self.assertEqual(1, len(h.data('PGP_KEY')))

    def test_handleEvent_domain_skips_username_already_seen(self):
        # Used to crash with NameError (userName undefined) on this path
        with self.harness() as h:
            h.route(LOOKUP, json=fixture_json('sfp_keybase/lookup_domain_chriscoyne.com.json'))
            h.run('DOMAIN_NAME', 'chriscoyne.com')
            before = len(h.emitted())
            h.run('DOMAIN_NAME', 'www.chriscoyne.com')
            self.assertEqual(before, len(h.emitted()))
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_keybase_link_is_looked_up_by_username(self):
        with self.harness() as h:
            h.route(LOOKUP, json=fixture_json('sfp_keybase/lookup_usernames_chris.json'))
            h.run('LINKED_URL_EXTERNAL', 'https://keybase.io/chris/sigs')
            self.assertIn('usernames=chris&', h.urls()[0])
            self.assertEqual(['chris'], h.data('USERNAME'))

    def test_handleEvent_non_keybase_link_is_ignored(self):
        with self.harness() as h:
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://keybase.io.example.com/chris'))
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://keybase.io/docs/api/1.0'))
            self.assertEqual([], h.requests)

    def test_handleEvent_username_mismatch_is_not_reported(self):
        with self.harness() as h:
            h.route(LOOKUP, json=fixture_json('sfp_keybase/lookup_usernames_chris.json'))
            self.assertEqual([], h.run('USERNAME', 'max'))

    def test_handleEvent_unknown_username_emits_nothing(self):
        with self.harness() as h:
            h.route(LOOKUP, json=fixture_json('sfp_keybase/lookup_usernames_not_found.json'))
            self.assertEqual([], h.run('USERNAME', 'keybase'))

    def test_handleEvent_input_error_emits_nothing(self):
        with self.harness() as h:
            h.route(LOOKUP, json=fixture_json('sfp_keybase/lookup_input_error.json'))
            self.assertEqual([], h.run('USERNAME', 'no_such_user'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_invalid_username_is_not_queried(self):
        with self.harness() as h:
            self.assertEqual([], h.run('USERNAME', 'zz-no-such-user-sf-0000'))
            self.assertEqual([], h.run('USERNAME', 'john.doe'))
            self.assertEqual([], h.requests)

    def test_handleEvent_http_error_emits_nothing(self):
        with self.harness() as h:
            h.route(LOOKUP, text='<html>502 Bad Gateway</html>', code=502)
            self.assertEqual([], h.run('USERNAME', 'chris'))

    def test_handleEvent_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(LOOKUP, text='{"status":{"code":0},"them":[')
            self.assertEqual([], h.run('USERNAME', 'chris'))
