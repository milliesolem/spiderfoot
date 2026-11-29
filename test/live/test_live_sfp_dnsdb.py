"""Live check for sfp_dnsdb.

The module calls https://api.dnsdb.info/dnsdb/v2/lookup/{rrset|rdata}/{name|ip}/...
with X-API-Key and Accept: application/x-ndjson, and parses Streaming API
Framing lines ({"cond":"begin"}, {"obj":{...}}, ..., {"cond":"succeeded"}).
Without a key the endpoint still answers 403 with a text/plain error.
"""

import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://api.dnsdb.info/dnsdb/v2'


class TestLiveDnsDb(unittest.TestCase):

    def test_endpoint_rejects_missing_key(self):
        res = live_fetch(f'{API}/lookup/rrset/name/farsightsecurity.com', headers={'Accept': 'application/x-ndjson'})
        self.assertEqual('403', res['code'])
        self.assertIn('X-API-Key', res['content'])

    def test_rrset_lookup_saf_shape(self):
        key = live_key('DNSDB')
        res = live_fetch(f'{API}/lookup/rrset/name/farsightsecurity.com?limit=5',
                         headers={'Accept': 'application/x-ndjson', 'X-API-Key': key})
        self.assertEqual('200', res['code'])
        lines = [json.loads(line) for line in res['content'].strip().split('\n') if line.strip()]
        self.assertEqual('begin', lines[0].get('cond'))
        self.assertIn(lines[-1].get('cond'), ('succeeded', 'limited'))
        objs = [line['obj'] for line in lines if 'obj' in line]
        for key in ('rrname', 'rrtype', 'rdata'):
            self.assertIn(key, objs[0])
        self.assertIsInstance(objs[0]['rdata'], list)
