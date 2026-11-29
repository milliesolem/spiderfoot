import json
import unittest

from test.live.conftest import live_fetch


class TestLiveDebounce(unittest.TestCase):
    """disposable.debounce.io still answers {"disposable": "true"|"false"}."""

    def test_disposable_domain_is_flagged(self):
        res = live_fetch('https://disposable.debounce.io/?email=test%40mailinator.com')
        self.assertEqual('200', res['code'])
        self.assertEqual({'disposable': 'true'}, json.loads(res['content']))

    def test_regular_domain_is_not_flagged(self):
        res = live_fetch('https://disposable.debounce.io/?email=info%40example.com')
        self.assertEqual('200', res['code'])
        self.assertEqual({'disposable': 'false'}, json.loads(res['content']))

    def test_invalid_input_error_shape(self):
        res = live_fetch('https://disposable.debounce.io/?email=notanemail')
        self.assertEqual('200', res['code'])
        self.assertIn('error', json.loads(res['content'])['debounce'])
