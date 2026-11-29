"""Live check for sfp_dnsgrep.

The module calls https://tls.bufferover.run/dns?q=.<domain> with the
x-api-key header and reads the JSON "Results" list, whose rows read
"<ip>,<sha256>,<organization>,<CN or SNI>" (and "Meta"."Errors"). Without a
key the AWS API Gateway in front of it answers 403 {"message":"Forbidden"},
which is how the module recognises a rejected key.
"""

import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://tls.bufferover.run/dns'


class TestLiveDnsGrep(unittest.TestCase):

    def test_endpoint_rejects_missing_key(self):
        res = live_fetch(f'{API}?q=.example.com')
        self.assertEqual('403', res['code'])
        self.assertEqual({'message': 'Forbidden'}, json.loads(res['content']))

    def test_documented_signup_and_format(self):
        res = live_fetch('https://tls.bufferover.run/')
        # The landing page is served with the gateway's status code; its text is what matters.
        self.assertIn('x-api-key', res['content'])
        self.assertIn('create_free_user', res['content'])
        self.assertIn('&lt;ip&gt;,&lt;sha256 certificate hash&gt;,&lt;Certificate Organization&gt;,&lt;CN or SNI&gt;',
                      res['content'])

    def test_results_shape(self):
        key = live_key('BUFFEROVER')
        res = live_fetch(f'{API}?q=.google.com', headers={'x-api-key': key})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIsInstance(data.get('Meta'), dict)
        self.assertIsInstance(data.get('Results'), list)
        self.assertTrue(data['Results'])
        self.assertGreaterEqual(len(data['Results'][0].split(',')), 4)
