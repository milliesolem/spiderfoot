import json
import unittest

from test.live.conftest import live_fetch


class TestLiveFortinet(unittest.TestCase):
    """FortiGuard Antispam blocklist lookup, as parsed by sfp_fortinet."""

    def test_check_blocklist_returns_spam_flag(self):
        res = live_fetch(
            'https://www.fortiguard.com/learnmore/check-blocklist',
            postData=json.dumps({'url': '8.8.8.8'}),
            headers={
                'Content-Type': 'application/json',
                'Accept': 'application/json',
                'Referer': 'https://www.fortiguard.com/services/antispam',
            },
        )
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('spam', data)
        self.assertIs(False, data['spam'])

    def test_antispam_page_still_hosts_the_lookup_bar(self):
        res = live_fetch('https://www.fortiguard.com/services/antispam')
        self.assertEqual('200', res['code'])
        self.assertIn('react_lookup_bar_antispam', res['content'])
