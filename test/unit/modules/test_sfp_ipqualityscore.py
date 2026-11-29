# Fixtures (sfp_ipqualityscore/), taken 2026-11-29:
#   ip_docs_example.json    - sample JSON response of the Proxy & VPN Detection API,
#                             https://www.ipqualityscore.com/documentation/proxy-detection-api/overview
#   email_docs_example.json - sample values of the Email Validation API documentation,
#                             https://www.ipqualityscore.com/documentation/email-validation-api/overview
#   phone_docs_example.json - sample values of the Phone Number Validation API documentation,
#                             https://www.ipqualityscore.com/documentation/phone-number-validation-api/overview
#   error_invalid_key.json  - real reply (HTTP 200) of /api/json/ip/<invalid key>/8.8.8.8.
import unittest

from modules.sfp_ipqualityscore import sfp_ipqualityscore
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://www\.ipqualityscore\.com/api/json/'


class TestModuleIpqualityscore(unittest.TestCase):

    def test_opts(self):
        module = sfp_ipqualityscore()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_ipqualityscore()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_ipqualityscore()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_ipqualityscore()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_ipqualityscore()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'PHONE_NUMBER'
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
        return ModuleHarness(sfp_ipqualityscore, self.default_options,
                             opts={**self.default_options, 'api_key': 'k3y', **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_abusive_ip_should_emit_malicious_and_geoinfo(self):
        with self.harness() as h:
            h.route(API + r'ip/k3y/192\.0\.2\.110\?strictness=0$', json=fixture_json('sfp_ipqualityscore/ip_docs_example.json'))
            h.run('IP_ADDRESS', '192.0.2.110')

            self.assertEqual([
                "IPQualityScore [192.0.2.110]\n - FRAUD SCORE: 25\n - BOT STATUS: False\n - RECENT ABUSE: True"
                "\n - ABUSE VELOCITY: medium\n - VPN: False\n - ACTIVE VPN: False\n - TOR: False\n - ACTIVE TOR: False"
            ], h.data('MALICIOUS_IPADDR'))
            self.assertEqual(['Houston, Texas, US 77001'], h.data('GEOINFO'))
            self.assertEqual({'RAW_RIR_DATA', 'MALICIOUS_IPADDR', 'GEOINFO'}, h.types())

    def test_handleEvent_clean_domain_should_emit_only_geoinfo(self):
        data = dict(fixture_json('sfp_ipqualityscore/ip_docs_example.json'), recent_abuse=False, fraud_score=0)
        with self.harness() as h:
            h.route(API + r'ip/k3y/spiderfoot\.net\?', json=data)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual([], h.data('MALICIOUS_INTERNET_NAME'))
            self.assertEqual(['Houston, Texas, US 77001'], h.data('GEOINFO'))

    def test_handleEvent_high_score_domain_should_emit_malicious_internet_name(self):
        data = dict(fixture_json('sfp_ipqualityscore/ip_docs_example.json'), recent_abuse=False, fraud_score=90)
        with self.harness() as h:
            h.route(API + r'ip/k3y/spiderfoot\.net\?', json=data)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(1, len(h.data('MALICIOUS_INTERNET_NAME')))
            self.assertIn(' - FRAUD SCORE: 90', h.data('MALICIOUS_INTERNET_NAME')[0])

    def test_handleEvent_phone_should_emit_line_type_and_geoinfo(self):
        with self.harness() as h:
            h.route(API + r'phone/k3y/\+18007132618\?strictness=0$', json=fixture_json('sfp_ipqualityscore/phone_docs_example.json'))
            h.run('PHONE_NUMBER', '+18007132618')
            self.assertEqual(['Toll Free'], h.data('PHONE_NUMBER_TYPE'))
            self.assertEqual(['Las Vegas, Nevada, US 89132'], h.data('GEOINFO'))
            self.assertEqual([], h.data('MALICIOUS_PHONE_NUMBER'))

    def test_handleEvent_email_flags_should_emit_disposable_compromised_and_malicious(self):
        data = dict(fixture_json('sfp_ipqualityscore/email_docs_example.json'), disposable=True, leaked=True, fraud_score=90)
        with self.harness() as h:
            h.route(API + r'email/k3y/noreply@example\.com\?strictness=0$', json=data)
            h.run('EMAILADDR', 'noreply@example.com')
            self.assertEqual(['noreply@example.com'], h.data('EMAILADDR_DISPOSABLE'))
            self.assertEqual(['noreply@example.com [Unknown]'], h.data('EMAILADDR_COMPROMISED'))
            self.assertEqual([
                "IPQualityScore [noreply@example.com]\n - FRAUD SCORE: 90\n - HONEYPOT: False"
                "\n - SPAM TRAP SCORE: none\n - RECENT ABUSE: False"
            ], h.data('MALICIOUS_EMAILADDR'))

    def test_handleEvent_clean_email_should_emit_nothing(self):
        with self.harness() as h:
            h.route(API + r'email/', json=fixture_json('sfp_ipqualityscore/email_docs_example.json'))
            self.assertEqual([], h.run('EMAILADDR', 'noreply@example.com'))

    def test_handleEvent_missing_fraud_score_does_not_crash(self):
        with self.harness() as h:
            h.route(API + r'ip/', json={'success': True, 'city': 'Houston', 'country_code': 'US'})
            h.run('IP_ADDRESS', '192.0.2.110')
            self.assertEqual(['Houston, US'], h.data('GEOINFO'))

    def test_handleEvent_invalid_key_should_set_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_ipqualityscore/error_invalid_key.json'))
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.110'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.111'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_invalid_input_is_not_fatal(self):
        with self.harness() as h:
            h.route(API, json={'success': False, 'message': 'Invalid email address. Please check the email and try again.'})
            self.assertEqual([], h.run('EMAILADDR', 'not-an-email@'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_should_emit_nothing(self):
        with self.harness() as h:
            h.route(API, text='<html>Bad Gateway</html>', code=502)
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.110'))

    def test_handleEvent_without_api_key_should_not_query(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.110'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
