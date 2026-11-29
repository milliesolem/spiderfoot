# sfp_reversewhois used to scrape https://reversewhois.io/?searchterm=...; on 2026-11-29 that page only
# pre-fills the search form and a POST answers "Captcha error - please try again." (reCAPTCHA), so the
# module now uses the ViewDNS.info Reverse Whois API that runs the site.
#
# Fixtures (test/unit/modules/fixtures/sfp_reversewhois/), read 2026-11-29:
#   reversewhois_chibrary.com.json  the Reverse Whois sample response of the official docs
#                                   (https://viewdns.info/api/reverse-whois-lookup/), trimmed to six matches,
#                                   with the query switched to one of its own domains
#   reversewhois_no_match.json      hand-built empty answer in the same shape
#   invalid_api_key.json            real HTTP 401 body of https://api.viewdns.info/reversewhois/?apikey=invalid&...
#                                   captured 2026-11-29
import unittest

from modules.sfp_reversewhois import sfp_reversewhois
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text, response

API = r'^https://api\.viewdns\.info/reversewhois/\?'
TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', 'biz', 'cx', 'xn--p1acf', '// ===END ICANN DOMAINS===']


class TestModuleReversewhois(unittest.TestCase):

    def test_opts(self):
        module = sfp_reversewhois()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_reversewhois()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_reversewhois()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_reversewhois()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_reversewhois()
        module.setup(sf, dict())

        target = SpiderFootTarget('example target value', 'IP_ADDRESS')
        module.setTarget(target)

        evt = SpiderFootEvent('ROOT', 'example data', '', '')

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def harness(self, **opts):
        return ModuleHarness(sfp_reversewhois, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k', **opts},
                             target_value='chibrary.com', target_type='INTERNET_NAME')

    def test_handleEvent_no_api_key_makes_no_request(self):
        with ModuleHarness(sfp_reversewhois, self.default_options, opts=self.default_options) as h:
            h.run('DOMAIN_NAME', 'chibrary.com')
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_handleEvent_domain_emits_affiliates_and_own_registrar(self):
        with self.harness() as h:
            h.route(API + r'apikey=k&q=chibrary\.com&page=1&output=json$',
                    json=fixture_json('sfp_reversewhois/reversewhois_chibrary.com.json'))

            h.run('DOMAIN_NAME', 'chibrary.com')

            self.assertEqual([], h.unmatched)
            affiliates = ['atheismfacts.org', 'chibrary.net', 'push.cx', 'thermite.biz', 'xn----9sbhtprbccqe3c.xn--p1acf']
            self.assertEqual(affiliates, h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual(affiliates, h.data('AFFILIATE_DOMAIN_NAME'))
            # only the searched domain's own registrar is attributed to it
            self.assertEqual(['NAME.COM, INC.'], h.data('DOMAIN_REGISTRAR'))
            self.assertEqual({'AFFILIATE_INTERNET_NAME', 'AFFILIATE_DOMAIN_NAME', 'DOMAIN_REGISTRAR'}, h.types())

    def test_query_follows_total_pages_up_to_maxpages(self):
        def page(url, kwargs):
            n = int(url.split('page=')[1].split('&')[0])
            return response(json_body={'query': {'tool': 'reversewhois_PRO', 'query': 'chibrary.com'},
                                       'response': {'total_pages': '3', 'current_page': str(n),
                                                    'matches': [{'domain': f'page{n}.com'}]}})

        with self.harness() as h:
            h.route(API, page)
            h.run('DOMAIN_NAME', 'chibrary.com')
            self.assertEqual(['page1.com', 'page2.com', 'page3.com'], h.data('AFFILIATE_INTERNET_NAME'))

        with self.harness(maxpages=2) as h:
            h.route(API, page)
            h.run('DOMAIN_NAME', 'chibrary.com')
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_invalid_key_sets_errorState_and_stops(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_reversewhois/invalid_api_key.json'), code=401)
            h.run('DOMAIN_NAME', 'chibrary.com')
            h.run('DOMAIN_NAME', 'example.com')
            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_no_match_or_bad_bodies_emit_nothing(self):
        for body in [fixture_text('sfp_reversewhois/reversewhois_no_match.json'), 'not json', '[]',
                     '{"query": {}, "response": {"error": "Invalid search term"}}']:
            with self.subTest(body=body[:20]):
                with self.harness() as h:
                    h.route(API, text=body)
                    h.run('DOMAIN_NAME', 'chibrary.com')
                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)
