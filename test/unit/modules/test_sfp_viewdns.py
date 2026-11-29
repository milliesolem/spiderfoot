# Fixtures (test/unit/modules/fixtures/sfp_viewdns/), read 2026-11-29:
#   reverseip_example.com.json            Reverse IP sample response of the official docs
#                                         (https://viewdns.info/api/reverse-ip-lookup/), trimmed to three domains
#                                         and one name upper-cased to pin the lower-casing
#   reversewhois_domain@example.com.json  Reverse Whois sample response of the official docs
#                                         (https://viewdns.info/api/reverse-whois-lookup/), trimmed, plus one
#                                         of the demoN.com placeholders the module skips
#   reversens_a.ns.facebook.com.json      Reverse NS sample response of the official docs
#                                         (https://viewdns.info/api/reverse-ns-lookup/), trimmed
#   invalid_api_key.json                  real HTTP 401 body of
#                                         https://api.viewdns.info/reverseip/?host=8.8.8.8&apikey=invalid&output=json
#                                         captured 2026-11-29
import json
import unittest

from modules.sfp_viewdns import sfp_viewdns
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text, response

API = r'^https://api\.viewdns\.info/'
TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', 'cx', 'xyz', 'dev', 'be', '// ===END ICANN DOMAINS===']


class TestModulViewdns(unittest.TestCase):

    def test_opts(self):
        module = sfp_viewdns()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_viewdns()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_viewdns()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_viewdns()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_viewdns()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'IP_ADDRESS'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def harness(self, target_value='example.com', target_type='INTERNET_NAME', **opts):
        return ModuleHarness(sfp_viewdns, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k', **opts},
                             target_value=target_value, target_type=target_type)

    def test_handleEvent_no_api_key_makes_no_request(self):
        with ModuleHarness(sfp_viewdns, self.default_options, opts=self.default_options) as h:
            h.run('EMAILADDR', 'domain@example.com')
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_handleEvent_emailaddr_emits_affiliates_from_reverse_whois(self):
        with self.harness() as h:
            h.route(API + r'reversewhois/\?apikey=k&q=domain%40example\.com&page=1&output=json$',
                    json=fixture_json('sfp_viewdns/reversewhois_domain@example.com.json'))

            h.run('EMAILADDR', 'domain@example.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['atheismfacts.org', 'chibrary.com', 'push.cx'], h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual(['atheismfacts.org', 'chibrary.com', 'push.cx'], h.data('AFFILIATE_DOMAIN_NAME'))
            self.assertEqual({'AFFILIATE_INTERNET_NAME', 'AFFILIATE_DOMAIN_NAME'}, h.types())
            for e in h.emitted():
                self.assertEqual('domain@example.com', e.sourceEvent.data)

    def test_handleEvent_ip_emits_verified_cohosts_only(self):
        with self.harness() as h:
            h.route(API + r'reverseip/\?apikey=k&host=93\.184\.215\.14&page=1&output=json$',
                    json=fixture_json('sfp_viewdns/reverseip_example.com.json'))
            h.dns_answer('A', '050799.xyz', ['93.184.215.14'])
            h.dns_answer('A', 'b-services.be', ['93.184.215.14'])
            h.dns_answer('A', 'atlabs.dev', ['192.0.2.1'])  # moved away since

            h.run('IP_ADDRESS', '93.184.215.14')

            self.assertEqual(['050799.xyz', 'b-services.be'], h.data('CO_HOSTED_SITE'))
            self.assertEqual({'CO_HOSTED_SITE'}, h.types())

    def test_handleEvent_ip_without_verify_and_maxcohost(self):
        with self.harness(verify=False, maxcohost=2) as h:
            h.route(API + r'reverseip/', json=fixture_json('sfp_viewdns/reverseip_example.com.json'))
            h.run('IP_ADDRESS', '93.184.215.14')
            # three co-hosts exceed maxcohost=2: the IP looks like shared hosting and is skipped
            self.assertEqual([], h.emitted())

        with self.harness(verify=False, maxcohost=3) as h:
            h.route(API + r'reverseip/', json=fixture_json('sfp_viewdns/reverseip_example.com.json'))
            h.run('IP_ADDRESS', '93.184.215.14')
            self.assertEqual(['050799.xyz', 'atlabs.dev', 'b-services.be'], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_provider_dns_on_target_runs_reverse_ns(self):
        with self.harness(target_value='facebook.com') as h:
            h.route(API + r'reversens/\?apikey=k&ns=a\.ns\.facebook\.com&page=1&output=json$',
                    json=fixture_json('sfp_viewdns/reversens_a.ns.facebook.com.json'))

            h.run('PROVIDER_DNS', 'a.ns.facebook.com')
            h.run('PROVIDER_DNS', 'ns1.digitalocean.com')  # not the target's own name server

            self.assertEqual(1, len(h.requests))
            self.assertEqual(['123riff.com', '321riff.net'], h.data('CO_HOSTED_SITE'))

    def test_query_follows_total_pages_without_duplicates(self):
        def page(url, kwargs):
            n = int(url.split('page=')[1].split('&')[0])
            return response(json_body={
                'query': {'tool': 'reversewhois_PRO', 'query': 'domain@example.com'},
                'response': {'result_count': '3', 'total_pages': '2', 'current_page': str(n),
                             'matches': [{'domain': f'p{n}a.com'}, {'domain': f'p{n}b.com'}] if n == 1
                             else [{'domain': 'p2a.com'}]},
            })

        with self.harness() as h:
            h.route(API + r'reversewhois/', page)
            h.run('EMAILADDR', 'domain@example.com')
            self.assertEqual(2, len(h.requests))
            self.assertIn('page=2', h.urls()[1])
            self.assertEqual(['p1a.com', 'p1b.com', 'p2a.com'], h.data('AFFILIATE_INTERNET_NAME'))

    def test_handleEvent_invalid_key_sets_errorState_and_stops(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_viewdns/invalid_api_key.json'), code=401)

            h.run('EMAILADDR', 'domain@example.com')
            h.run('EMAILADDR', 'other@example.com')

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_success_false_body_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_viewdns/invalid_api_key.json'), code=200)
            h.run('IP_ADDRESS', '93.184.215.14')
            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)

    def test_handleEvent_bad_bodies_emit_nothing(self):
        bodies = [
            ('not json', False),
            (json.dumps({'query': {'tool': 'reverseip_PRO'}, 'response': {'domain_count': '0', 'domains': []}}), False),
            (json.dumps({'query': {'tool': 'reverseip_PRO'}, 'response': {'error': 'Invalid host'}}), False),
            ('Query limit reached for the supplied API key.', True),
        ]
        for body, fatal in bodies:
            with self.subTest(body=body[:30]):
                with self.harness() as h:
                    h.route(API, text=body)
                    h.run('IP_ADDRESS', '93.184.215.14')
                    self.assertEqual([], h.emitted())
                    self.assertEqual(fatal, h.module.errorState)

        with self.harness() as h:
            h.run('IP_ADDRESS', '93.184.215.14')  # unrouted: no response at all
            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)

    def test_query_stops_at_maxpages(self):
        def page(url, kwargs):
            n = int(url.split('page=')[1].split('&')[0])
            return response(json_body={
                'query': {'tool': 'reversewhois_PRO', 'query': 'domain@example.com'},
                'response': {'result_count': '5000', 'total_pages': '5', 'current_page': str(n),
                             'matches': [{'domain': f'page{n}.com'}]},
            })

        with self.harness(maxpages=2) as h:
            h.route(API + r'reversewhois/', page)
            h.run('EMAILADDR', 'domain@example.com')
            # total_pages is 5, but each page costs a credit
            self.assertEqual(2, len(h.requests))
            self.assertEqual(['page1.com', 'page2.com'], h.data('AFFILIATE_INTERNET_NAME'))

    def test_handleEvent_target_is_not_its_own_affiliate_or_cohost(self):
        whois = {'query': {'tool': 'reversewhois_PRO', 'query': 'domain@example.com'},
                 'response': {'total_pages': '1', 'current_page': '1',
                              'matches': [{'domain': 'example.com'}, {'domain': 'example.net'}]}}
        reverseip = {'query': {'tool': 'reverseip_PRO', 'host': '93.184.215.14'},
                     'response': {'domain_count': '3', 'domains': [
                         {'name': 'example.com'}, {'name': 'www.example.com'}, {'name': 'example.org'}]}}

        with self.harness(verify=False) as h:
            h.route(API + r'reversewhois/', json=whois)
            h.route(API + r'reverseip/', json=reverseip)
            h.run('EMAILADDR', 'domain@example.com')
            h.run('IP_ADDRESS', '93.184.215.14')
            self.assertEqual(['example.net'], h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual(['example.org'], h.data('CO_HOSTED_SITE'))

        with self.harness(verify=False, cohostsamedomain=True) as h:
            h.route(API + r'reverseip/', json=reverseip)
            h.run('IP_ADDRESS', '93.184.215.14')
            self.assertEqual(['example.com', 'www.example.com', 'example.org'], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_human_name_target_keeps_all_results(self):
        # SpiderFootTarget.matches() is True for anything when the target is a HUMAN_NAME
        with self.harness(target_value='Example Person', target_type='HUMAN_NAME', verify=False) as h:
            h.route(API + r'reversewhois/', json=fixture_json('sfp_viewdns/reversewhois_domain@example.com.json'))
            h.route(API + r'reverseip/', json=fixture_json('sfp_viewdns/reverseip_example.com.json'))
            h.run('EMAILADDR', 'domain@example.com')
            h.run('IP_ADDRESS', '93.184.215.14')
            self.assertEqual(['atheismfacts.org', 'chibrary.com', 'push.cx'], h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual(['050799.xyz', 'atlabs.dev', 'b-services.be'], h.data('CO_HOSTED_SITE'))
