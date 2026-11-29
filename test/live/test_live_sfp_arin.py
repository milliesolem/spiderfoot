import json
import unittest

from test.live.conftest import live_fetch

RWS = 'https://whois.arin.net/rest'
JSON = {'Accept': 'application/json'}


class TestLiveArin(unittest.TestCase):
    """ARIN Whois-RWS still serves the POC JSON that sfp_arin parses."""

    def test_domain_poc_search_shape(self):
        res = live_fetch(f'{RWS}/pocs;domain=@google.com', headers=JSON)
        self.assertEqual('200', res['code'])
        refs = json.loads(res['content'])['pocs']['pocRef']
        refs = refs if isinstance(refs, list) else [refs]
        for key in ('@handle', '@name', '$'):
            self.assertIn(key, refs[0])
        self.assertTrue(refs[0]['$'].startswith(f'{RWS}/poc/'))
        # Person POCs keep the "Surname, Given" form the module relies on
        self.assertTrue(any(', ' in r['@name'] for r in refs))

    def test_poc_record_carries_emails(self):
        res = live_fetch(f'{RWS}/poc/ZG39-ARIN', headers=JSON)
        self.assertEqual('200', res['code'])
        poc = json.loads(res['content'])['poc']
        self.assertIn('emails', poc)
        self.assertIn('@', json.dumps(poc['emails']))
        # Role accounts are told apart by this flag
        self.assertEqual('Y', poc['isRoleAccount']['$'])

    def test_person_poc_record_has_first_and_last_name(self):
        res = live_fetch(f'{RWS}/pocs;domain=@google.com', headers=JSON)
        self.assertEqual('200', res['code'])
        refs = json.loads(res['content'])['pocs']['pocRef']
        refs = refs if isinstance(refs, list) else [refs]
        person = next(r for r in refs if ', ' in r['@name'])
        res = live_fetch(person['$'], headers=JSON)
        self.assertEqual('200', res['code'])
        poc = json.loads(res['content'])['poc']
        self.assertEqual('N', poc['isRoleAccount']['$'])
        self.assertTrue(poc['firstName']['$'])
        self.assertTrue(poc['lastName']['$'])

    def test_empty_search_is_a_404(self):
        res = live_fetch(f'{RWS}/pocs;domain=@spiderfoot.net', headers=JSON)
        self.assertEqual('404', res['code'])
