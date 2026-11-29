# Fixtures (sfp_zetalytics/):
#   error_401.json - real reply of https://zonecruncher.com/api/v1/subdomains?q=spiderfoot.net&token=<invalid>,
#                    captured 2026-11-29.
#   subdomains.json, hostname.json, email_domain.json - written to the response shape the
#                    module and OWASP Amass (resources/scripts/api/zetalytics.ads) parse:
#                    {"results": [{"qname": ...}]} and {"results": [{"d": ...}]}. The vendor's
#                    API docs (zonecruncher.com/api-v1-docs/) require a token, so no live
#                    success sample could be captured.
import unittest

from modules.sfp_zetalytics import sfp_zetalytics
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'io', '// ===END ICANN DOMAINS===']
API = r'^https://zonecruncher\.com/api/v1'


class TestModuleZetalytics(unittest.TestCase):

    def test_opts(self):
        module = sfp_zetalytics()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_zetalytics()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_zetalytics()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_zetalytics()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_zetalytics()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'INTERNET_NAME'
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

    def harness(self, **opts):
        return ModuleHarness(sfp_zetalytics, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k' * 32, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_domain_should_emit_subdomains_and_affiliates(self):
        with self.harness() as h:
            h.route(API + r'/subdomains\?q=spiderfoot\.net&token=k{32}$', json=fixture_json('sfp_zetalytics/subdomains.json'))
            h.route(API + r'/email_domain\?q=spiderfoot\.net&token=k{32}$', json=fixture_json('sfp_zetalytics/email_domain.json'))
            h.dns_answer('A', 'www.spiderfoot.net', ['104.21.32.1'])
            h.run('DOMAIN_NAME', 'spiderfoot.net')

            self.assertEqual(['www.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual(['api.spiderfoot.net'], h.data('INTERNET_NAME_UNRESOLVED'))
            self.assertEqual(['spiderfoot.io', 'binarypool.com'], h.data('AFFILIATE_DOMAIN_NAME'))
            self.assertEqual([], h.data('DOMAIN_NAME'))
            self.assertEqual(2, len(h.data('RAW_RIR_DATA')))
            self.assertEqual([], h.unmatched)

    def test_handleEvent_hostname_should_emit_names_below_it(self):
        with self.harness(verify=False) as h:
            h.route(API + r'/hostname\?q=www\.spiderfoot\.net&token=', json=fixture_json('sfp_zetalytics/hostname.json'))
            h.run('INTERNET_NAME', 'www.spiderfoot.net')
            # The queried name itself and the null qname are skipped.
            self.assertEqual(['cdn.www.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_handleEvent_email_should_emit_affiliate_domains(self):
        with self.harness() as h:
            h.route(API + r'/email_address\?q=admin%40spiderfoot\.net&token=', json={'results': [{'d': 'spiderfoot.io'}, {'d': 7}]})
            h.run('EMAILADDR', 'admin@spiderfoot.net')
            self.assertEqual(['spiderfoot.io'], h.data('AFFILIATE_DOMAIN_NAME'))

    def test_handleEvent_queried_domain_is_not_its_own_affiliate(self):
        # Reverse WHOIS on @spiderfoot.net also lists spiderfoot.net itself.
        with self.harness() as h:
            h.route(API + r'/subdomains', json={'results': []})
            h.route(API + r'/email_domain', json={'results': [{'d': 'spiderfoot.net'}, {'d': 'Spiderfoot.NET.'}, {'d': 'spiderfoot.io'}]})
            h.route(API + r'/email_address', json={'results': [{'d': 'spiderfoot.net'}, {'d': 'binarypool.com'}]})
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            h.run('EMAILADDR', 'steve@spiderfoot.net')
            self.assertEqual(['spiderfoot.io', 'binarypool.com'], h.data('AFFILIATE_DOMAIN_NAME'))

    def test_handleEvent_subdomain_that_is_a_domain_should_emit_domain_name(self):
        with self.harness(verify=False) as h:
            h.route(API + r'/subdomains', json={'results': [{'qname': 'spiderfoot.io'}]})
            h.route(API + r'/email_domain', json={'results': []})
            h.target.setAlias('spiderfoot.io', 'INTERNET_NAME')
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(['spiderfoot.io'], h.data('INTERNET_NAME'))
            self.assertEqual(['spiderfoot.io'], h.data('DOMAIN_NAME'))

    def test_handleEvent_invalid_token_should_set_errorState(self):
        with self.harness() as h:
            h.route(API, code=401, text=fixture_text('sfp_zetalytics/error_401.json'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            # The email_domain query is not attempted after the token was rejected.
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_empty_and_malformed_responses_should_emit_nothing(self):
        with self.harness() as h:
            h.route(API + r'/subdomains', json={'results': []})
            h.route(API + r'/email_domain', text='not json')
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_without_api_key_should_not_query(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
