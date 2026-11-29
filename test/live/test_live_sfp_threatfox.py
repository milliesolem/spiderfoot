import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://threatfox-api.abuse.ch/api/v1/'


class TestLiveThreatfox(unittest.TestCase):
    """ThreatFox still requires an Auth-Key and answers search_ioc with query_status/data."""

    def test_unauthenticated_request_is_rejected(self):
        res = live_fetch(API, postData=json.dumps({'query': 'search_ioc', 'search_term': '8.8.8.8'}))
        self.assertEqual('401', res['code'])

    def test_search_ioc_shape(self):
        key = live_key('ABUSECH')
        res = live_fetch(API, headers={'Auth-Key': key, 'Accept': 'application/json'},
                         postData=json.dumps({'query': 'get_iocs', 'days': 1}))
        self.assertEqual('200', res['code'])
        recent = json.loads(res['content'])
        self.assertEqual('ok', recent['query_status'])
        ip_iocs = [ioc for ioc in recent['data'] if ioc['ioc_type'] == 'ip:port']
        if not ip_iocs:
            self.skipTest('no ip:port IOCs in the last day')

        ip = ip_iocs[0]['ioc'].rsplit(':', 1)[0]
        res = live_fetch(API, headers={'Auth-Key': key, 'Accept': 'application/json'},
                         postData=json.dumps({'query': 'search_ioc', 'search_term': ip, 'exact_match': True}))
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('ok', data['query_status'])
        self.assertTrue(any(ioc['ioc'].startswith(f'{ip}:') for ioc in data['data']))

        res = live_fetch(API, headers={'Auth-Key': key, 'Accept': 'application/json'},
                         postData=json.dumps({'query': 'search_ioc', 'search_term': '192.0.2.1', 'exact_match': True}))
        self.assertEqual('no_result', json.loads(res['content'])['query_status'])
