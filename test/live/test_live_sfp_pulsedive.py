import json
import time
import unittest

from test.live.conftest import live_fetch

API = 'https://pulsedive.com/api/indicator.php'


class TestLivePulsedive(unittest.TestCase):
    """The Pulsedive indicator endpoint still serves the fields sfp_pulsedive parses.

    Keyless access is allowed at 1 request/second, so the checks pause between calls.
    """

    def tearDown(self):
        time.sleep(1.5)

    def test_indicator_shape(self):
        res = live_fetch(f'{API}?indicator=8.8.8.8', useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIsInstance(data['iid'], int)
        self.assertIsInstance(data['threats'], list)
        self.assertTrue(data['threats'])
        for key in ('name', 'category', 'stamp_linked'):
            self.assertIn(key, data['threats'][0])
        self.assertIsInstance(data['attributes']['port'], list)

    def test_unknown_indicator_is_404_with_error(self):
        res = live_fetch(f'{API}?indicator=zz9q-notreal-spiderfoot.example', useragent='SpiderFoot')
        self.assertEqual('404', res['code'])
        self.assertIn('error', json.loads(res['content']))

    def test_invalid_key_is_401(self):
        res = live_fetch(f'{API}?indicator=8.8.8.8&key=invalidkey', useragent='SpiderFoot')
        self.assertEqual('401', res['code'])
        self.assertIn('error', json.loads(res['content']))
