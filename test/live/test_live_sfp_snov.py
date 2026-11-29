import json
import unittest
import urllib.parse

from test.live.conftest import live_fetch, live_key

FORM = {'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json'}


class TestLiveSnov(unittest.TestCase):
    """Snov.io OAuth token and v2 domain-emails endpoints, as used by sfp_snov.

    Bogus credentials get a JSON 401 ({"error": "Unauthorized"} for the token,
    {"error": "Unauthenticated"} for the API), whereas a path that does not
    exist gets a 404, so the 401 proves each endpoint is still served.
    """

    def test_access_token_endpoint_exists(self):
        res = live_fetch('https://api.snov.io/v1/oauth/access_token', headers=FORM,
                         postData=urllib.parse.urlencode({'grant_type': 'client_credentials', 'client_id': 'x', 'client_secret': 'y'}))
        self.assertEqual('401', res['code'])
        self.assertEqual({'error': 'Unauthorized'}, json.loads(res['content']))

    def test_domain_emails_start_endpoint_exists(self):
        res = live_fetch('https://api.snov.io/v2/domain-search/domain-emails/start',
                         headers={**FORM, 'Authorization': 'Bearer invalid'},
                         postData=urllib.parse.urlencode({'domain': 'snov.io'}))
        self.assertEqual('401', res['code'])
        self.assertEqual({'error': 'Unauthenticated'}, json.loads(res['content']))

    def test_unknown_path_is_404(self):
        res = live_fetch('https://api.snov.io/v2/does-not-exist')
        self.assertEqual('404', res['code'])

    def test_domain_emails_flow(self):
        client_id = live_key('SNOV_ID')
        client_secret = live_key('SNOV_SECRET')
        res = live_fetch('https://api.snov.io/v1/oauth/access_token', headers=FORM,
                         postData=urllib.parse.urlencode({'grant_type': 'client_credentials', 'client_id': client_id, 'client_secret': client_secret}))
        self.assertEqual('200', res['code'])
        token = json.loads(res['content'])['access_token']

        res = live_fetch('https://api.snov.io/v2/domain-search/domain-emails/start',
                         headers={**FORM, 'Authorization': f'Bearer {token}'},
                         postData=urllib.parse.urlencode({'domain': 'snov.io'}))
        self.assertEqual('200', res['code'])
        task_hash = json.loads(res['content'])['meta']['task_hash']

        res = live_fetch(f'https://api.snov.io/v2/domain-search/domain-emails/result/{task_hash}',
                         headers={'Authorization': f'Bearer {token}'})
        self.assertEqual('200', res['code'])
        body = json.loads(res['content'])
        self.assertIn(body['status'], ['completed', 'in progress'])
        self.assertIn('next', body['meta'])
