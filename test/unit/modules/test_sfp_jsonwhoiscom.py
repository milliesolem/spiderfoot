# Fixtures (test/unit/modules/fixtures/sfp_jsonwhoiscom/), read 2026-11-29:
#   whois_google.com.json            the google.com response example of the official docs
#                                    (https://jsonwhois.com/docs#whois-lookup), verbatim
#   whois_example.com_contacts.json  hand-built on the documented field list of the same page: one full
#                                    registrant contact and one REDACTED admin contact
#   whois_available.json             hand-built unregistered-domain answer (status "available")
#   incorrect_api_key.json           real HTTP 200 body of https://jsonwhois.com/api/v1/whois?domain=example.com
#                                    with an invalid key, captured 2026-11-29 (also listed under "Errors" in the docs)
#   limit_reached.json, call_failed.json, invalid_domain.json
#                                    the error bodies listed under "Errors" in the docs
import unittest

from modules.sfp_jsonwhoiscom import sfp_jsonwhoiscom
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://jsonwhois\.com/api/v1/whois\?domain='


class TestModuleJsonwhoiscom(unittest.TestCase):

    def test_opts(self):
        module = sfp_jsonwhoiscom()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_jsonwhoiscom()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_jsonwhoiscom()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_jsonwhoiscom()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "404"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_jsonwhoiscom()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["401", "402", "403", "429", "500", "502", "503"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_jsonwhoiscom()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_jsonwhoiscom()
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

    def harness(self, target_value='google.com', **opts):
        return ModuleHarness(sfp_jsonwhoiscom, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', 'delay': 0, **opts},
                             target_value=target_value, target_type='INTERNET_NAME')

    def test_handleEvent_no_api_key_makes_no_request(self):
        with ModuleHarness(sfp_jsonwhoiscom, self.default_options, opts={**self.default_options, 'delay': 0}) as h:
            h.run('DOMAIN_NAME', 'google.com')
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_handleEvent_domain_documented_example(self):
        with self.harness() as h:
            h.route(API + r'google\.com$', json=fixture_json('sfp_jsonwhoiscom/whois_google.com.json'))

            h.run('DOMAIN_NAME', 'google.com')

            self.assertEqual([], h.unmatched)
            req = h.requests[0]
            self.assertEqual('Token token=k', req['headers']['Authorization'])
            self.assertEqual(['RAW_RIR_DATA', 'DOMAIN_WHOIS', 'DOMAIN_REGISTRAR', 'PROVIDER_DNS', 'PROVIDER_DNS'],
                             [e.eventType for e in h.emitted()])
            self.assertEqual(['Markmonitor Inc.'], h.data('DOMAIN_REGISTRAR'))
            self.assertEqual(['ns1.google.com', 'ns2.google.com'], h.data('PROVIDER_DNS'))
            self.assertEqual(['...'], h.data('DOMAIN_WHOIS'))
            self.assertIn("'domain_id': '2138514_DOMAIN_COM-VRSN'", h.data('RAW_RIR_DATA')[0])

    def test_handleEvent_domain_contacts_skip_redacted_fields(self):
        with self.harness(target_value='example.com') as h:
            h.route(API + r'example\.com$', json=fixture_json('sfp_jsonwhoiscom/whois_example.com_contacts.json'))

            h.run('DOMAIN_NAME', 'example.com')

            self.assertEqual(['hostmaster@example.com'], h.data('EMAILADDR_GENERIC'))
            self.assertEqual(['admin@iana.org'], h.data('AFFILIATE_EMAILADDR'))
            self.assertEqual([], h.data('EMAILADDR'))
            self.assertEqual(['+13103015800'], h.data('PHONE_NUMBER'))
            self.assertEqual(['12025 Waterfront Drive, Suite 300, Los Angeles, CA, 90094, United States'],
                             h.data('PHYSICAL_ADDRESS'))
            self.assertEqual(['a.iana-servers.net', 'b.iana-servers.net'], h.data('PROVIDER_DNS'))
            self.assertEqual(['RESERVED-Internet Assigned Numbers Authority'], h.data('DOMAIN_REGISTRAR'))
            raw = h.data('RAW_RIR_DATA')
            self.assertIn('Possible full name Example Registrant', raw)
            self.assertFalse([r for r in raw if r.startswith('Possible full name REDACTED')])
            self.assertTrue(h.data('DOMAIN_WHOIS')[0].startswith('Domain Name: EXAMPLE.COM'))

    def test_handleEvent_affiliate_domain(self):
        with self.harness(target_value='example.com') as h:
            h.route(API + r'example\.com$', json=fixture_json('sfp_jsonwhoiscom/whois_example.com_contacts.json'))
            h.route(API + r'spiderfoot-unregistered-example\.com$', json=fixture_json('sfp_jsonwhoiscom/whois_available.json'))

            h.run('AFFILIATE_DOMAIN_NAME', 'example.com')
            h.run('AFFILIATE_DOMAIN_NAME', 'spiderfoot-unregistered-example.com')

            self.assertEqual(2, len(h.data('AFFILIATE_DOMAIN_WHOIS')))
            self.assertEqual(['spiderfoot-unregistered-example.com'], h.data('AFFILIATE_DOMAIN_UNREGISTERED'))
            for t in ['DOMAIN_WHOIS', 'DOMAIN_REGISTRAR', 'PROVIDER_DNS', 'PHONE_NUMBER', 'PHYSICAL_ADDRESS']:
                self.assertEqual([], h.data(t))

    def test_handleEvent_fatal_errors_set_errorState_and_stop(self):
        cases = [
            (200, fixture_text('sfp_jsonwhoiscom/incorrect_api_key.json')),
            (200, fixture_text('sfp_jsonwhoiscom/limit_reached.json')),
            (401, 'HTTP Token: Access denied.\n'),
        ]
        for code, body in cases:
            with self.subTest(body=body):
                with self.harness() as h:
                    h.route(API, text=body, code=code)
                    h.run('DOMAIN_NAME', 'google.com')
                    h.run('DOMAIN_NAME', 'example.com')
                    self.assertEqual([], h.emitted())
                    self.assertTrue(h.module.errorState)
                    self.assertEqual(1, len(h.requests))

    def test_handleEvent_nonfatal_errors_emit_nothing(self):
        cases = [
            (500, fixture_text('sfp_jsonwhoiscom/call_failed.json')),
            (400, fixture_text('sfp_jsonwhoiscom/invalid_domain.json')),
            (404, ''),
            (200, 'not json'),
            (200, '[]'),
        ]
        for code, body in cases:
            with self.subTest(code=code, body=body):
                with self.harness() as h:
                    h.route(API, text=body, code=code)
                    h.run('DOMAIN_NAME', 'google.com')
                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)
