import json
import time
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://haveibeenpwned.com/api/v3'
TEST_KEY = '00000000000000000000000000000000'


def hibp(path, key):
    # The API wants a user agent naming the application.
    return live_fetch(f'{API}/{path}', headers={'Accept': 'application/json', 'hibp-api-key': key}, useragent='SpiderFoot')


class TestLiveHaveibeenpwned(unittest.TestCase):
    """The v3 breachedaccount / pasteaccount endpoints sfp_haveibeenpwned reads still exist."""

    def test_breachedaccount_with_test_key(self):
        # HIBP's documented test key works for addresses on hibp-integration-tests.com.
        res = hibp('breachedaccount/multiple-breaches%40hibp-integration-tests.com', TEST_KEY)
        self.assertEqual('200', res['code'])
        names = [b['Name'] for b in json.loads(res['content'])]
        self.assertIn('Adobe', names)

    def test_breachedaccount_not_found_is_404(self):
        time.sleep(2)
        res = hibp('breachedaccount/opt-out%40hibp-integration-tests.com', TEST_KEY)
        self.assertEqual('404', res['code'])

    def test_pasteaccount_shape(self):
        key = live_key('HAVEIBEENPWNED')
        res = hibp('pasteaccount/account-exists%40hibp-integration-tests.com', key)
        self.assertEqual('200', res['code'])
        paste = json.loads(res['content'])[0]
        for field in ('Source', 'Id'):
            self.assertIn(field, paste)
