import json
import time
import unittest

from test.live.conftest import live_fetch, live_key

PAYLOAD = json.dumps({"term": "spiderfoot.net", "buckets": [], "lookuplevel": 0, "maxresults": 10,
                      "timeout": 0, "datefrom": "", "dateto": "", "sort": 4, "media": 0, "terminate": []})


class TestLiveIntelx(unittest.TestCase):
    """The IntelligenceX search endpoints sfp_intelx calls still exist on every API host."""

    def test_hosts_reject_bad_key_with_401(self):
        for host in ('2.intelx.io', 'free.intelx.io'):
            for path in ('intelligent/search', 'phonebook/search'):
                with self.subTest(host=host, path=path):
                    res = live_fetch(f'https://{host}/{path}', postData=PAYLOAD,
                                     headers={'x-key': '00000000-0000-0000-0000-000000000000'})
                    self.assertEqual('401', res['code'])

    def test_intelligent_search_shape(self):
        key = live_key('INTELX')
        host = 'free.intelx.io'
        res = live_fetch(f'https://{host}/intelligent/search', postData=PAYLOAD, headers={'x-key': key})
        self.assertEqual('200', res['code'])
        started = json.loads(res['content'])
        self.assertEqual(0, started['status'])
        time.sleep(2)
        res = live_fetch(f"https://{host}/intelligent/search/result?id={started['id']}&limit=10", headers={'x-key': key})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('status', data)
        self.assertIn('records', data)
