import json
import unittest

from test.live.conftest import live_fetch, live_key

API = 'https://api.viewdns.info/reversewhois/'


class TestLiveReversewhois(unittest.TestCase):
    """The ViewDNS.info Reverse Whois API still serves what sfp_reversewhois parses."""

    def test_bad_key_is_rejected_with_a_json_401(self):
        res = live_fetch(f'{API}?apikey=invalid&q=example.com&page=1&output=json', useragent='SpiderFoot')
        self.assertEqual('401', res['code'])
        data = json.loads(res['content'])
        self.assertIs(False, data['success'])

    def test_reversewhois_io_web_form_is_still_captcha_gated(self):
        """If this fails, reversewhois.io answers without a CAPTCHA again and could be scraped keyless."""
        res = live_fetch('https://www.reversewhois.io/?', postData={'searchterm': 'example.com'})
        self.assertEqual('200', res['code'])
        self.assertIn('Captcha error', res['content'])

    def test_reverse_whois_by_domain_shape(self):
        key = live_key('VIEWDNS')
        res = live_fetch(f'{API}?apikey={key}&q=example.com&page=1&output=json', useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertIn('total_pages', data['response'])
        for m in data['response'].get('matches', []):
            self.assertIn('domain', m)
            self.assertIn('registrar', m)
