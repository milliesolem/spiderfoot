# Fixtures (test/unit/modules/fixtures/sfp_abstractapi/), taken 2026-11-29:
#   company_v2_airbnb.com.json   example reply of https://docs.abstractapi.com/api/company-enrichment (v2)
#   phone_14152007986.json       example reply of https://docs.abstractapi.com/api/phone-validation
#   ipgeo_166.171.248.255.json   example reply of https://docs.abstractapi.com/api/ip-geolocation
#   error_unauthorized.json      real HTTP 401 body from companyenrichment.abstractapi.com/v2 with a bad key
#   error_too_many_requests.json real HTTP 429 body (1 request/second limit) from the same host
import unittest
from unittest import mock

from modules.sfp_abstractapi import sfp_abstractapi
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

COMPANY = r'^https://companyenrichment\.abstractapi\.com/v2/\?api_key=ck&domain='
PHONE = r'^https://phonevalidation\.abstractapi\.com/v1/\?api_key=pk&phone='
IPGEO = r'^https://ipgeolocation\.abstractapi\.com/v1/\?api_key=ik&ip_address='
KEYS = {'companyenrichment_api_key': 'ck', 'phonevalidation_api_key': 'pk', 'ipgeolocation_api_key': 'ik'}


class TestModuleAbstractapi(unittest.TestCase):

    def test_opts(self):
        module = sfp_abstractapi()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_abstractapi()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_abstractapi()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_abstractapi()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "204", "429"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_abstractapi()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["401", "422", "500", "502", "503"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_abstractapi()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_abstractapi()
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

    def setUp(self):
        patcher = mock.patch('modules.sfp_abstractapi.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, target='airbnb.com', **opts):
        return ModuleHarness(sfp_abstractapi, self.default_options,
                             opts={**self.default_options, **KEYS, **opts},
                             target_value=target, target_type='INTERNET_NAME')

    def test_handleEvent_domain_emits_company_details(self):
        with self.harness() as h:
            h.route(COMPANY + r'airbnb\.com$', json=fixture_json('sfp_abstractapi/company_v2_airbnb.com.json'))

            h.run('DOMAIN_NAME', 'airbnb.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['Airbnb'], h.data('COMPANY_NAME'))
            self.assertEqual(['LinkedIn (Company): <SFURL>https://linkedin.com/company/airbnb</SFURL>',
                              'Facebook: <SFURL>https://facebook.com/airbnb</SFURL>',
                              'Twitter: <SFURL>https://twitter.com/airbnb</SFURL>',
                              'Instagram: <SFURL>https://instagram.com/airbnb</SFURL>'], h.data('SOCIAL_MEDIA'))
            self.assertEqual(['San Francisco, California, United States'], h.data('GEOINFO'))
            self.assertEqual(['888 Brannan Street, San Francisco, California, 94103, United States'], h.data('PHYSICAL_ADDRESS'))
            self.assertEqual(['37.7719568, -122.4054484'], h.data('PHYSICAL_COORDINATES'))
            self.assertEqual(['+14155104027'], h.data('PHONE_NUMBER'))
            self.assertEqual(['support@airbnb.com'], h.data('EMAILADDR'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))
            for e in h.emitted():
                self.assertEqual('airbnb.com', e.sourceEvent.data)

    def test_handleEvent_company_email_on_other_domain_is_affiliate(self):
        data = fixture_json('sfp_abstractapi/company_v2_airbnb.com.json')
        data['email_addresses'] = ['press@airbnb-media.org']
        with self.harness() as h:
            h.route(COMPANY, json=data)
            h.run('DOMAIN_NAME', 'airbnb.com')
            self.assertEqual([], h.data('EMAILADDR'))
            self.assertEqual(['press@airbnb-media.org'], h.data('AFFILIATE_EMAILADDR'))

    def test_handleEvent_company_v1_field_names_still_parse(self):
        v1 = {'name': 'Airbnb', 'domain': 'airbnb.com', 'country': 'United States', 'locality': 'San Francisco',
              'linkedin_url': 'linkedin.com/company/airbnb'}
        with self.harness() as h:
            h.route(COMPANY, json=v1)
            h.run('DOMAIN_NAME', 'airbnb.com')
            self.assertEqual(['Airbnb'], h.data('COMPANY_NAME'))
            self.assertEqual(['San Francisco, United States'], h.data('GEOINFO'))

    def test_handleEvent_unknown_company_emits_nothing(self):
        for body in [{'company_name': 'To Be Confirmed'}, {'domain': 'nope.example', 'company_name': None}]:
            with self.subTest(body=body), self.harness() as h:
                h.route(COMPANY, json=body)
                self.assertEqual([], h.run('DOMAIN_NAME', 'nope.example'))

    def test_handleEvent_phone_emits_carrier_and_location(self):
        with self.harness() as h:
            h.route(PHONE + r'%2B14152007986$', json=fixture_json('sfp_abstractapi/phone_14152007986.json'))

            h.run('PHONE_NUMBER', '+14152007986')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['T-Mobile USA, Inc.'], h.data('PROVIDER_TELCO'))
            self.assertEqual(['California, United States'], h.data('GEOINFO'))
            self.assertEqual({'RAW_RIR_DATA', 'PROVIDER_TELCO', 'GEOINFO'}, h.types())

    def test_handleEvent_invalid_phone_emits_nothing(self):
        data = fixture_json('sfp_abstractapi/phone_14152007986.json')
        data['valid'] = False
        with self.harness() as h:
            h.route(PHONE, json=data)
            self.assertEqual([], h.run('PHONE_NUMBER', '+10000000000'))

    def test_handleEvent_ip_emits_geoinfo_and_coordinates(self):
        with self.harness() as h:
            h.route(IPGEO + r'166\.171\.248\.255$', json=fixture_json('sfp_abstractapi/ipgeo_166.171.248.255.json'))

            h.run('IP_ADDRESS', '166.171.248.255')

            self.assertEqual(['San Jose, California, 95141, United States, North America'], h.data('GEOINFO'))
            self.assertEqual(['37.1835, -121.7714'], h.data('PHYSICAL_COORDINATES'))
            self.assertEqual([], h.data('VPN_HOST'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_handleEvent_ip_flagged_as_vpn(self):
        data = fixture_json('sfp_abstractapi/ipgeo_166.171.248.255.json')
        data['security']['is_vpn'] = True
        with self.harness() as h:
            h.route(IPGEO, json=data)
            h.run('IPV6_ADDRESS', '2001:db8::1')
            self.assertEqual(['2001:db8::1'], h.data('VPN_HOST'))

    def test_handleEvent_only_queries_endpoints_with_keys(self):
        with self.harness(companyenrichment_api_key='', phonevalidation_api_key='') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'airbnb.com'))
            self.assertEqual([], h.run('PHONE_NUMBER', '+14152007986'))
            self.assertEqual([], h.requests)
            self.assertFalse(h.module.errorState)

    def test_handleEvent_invalid_key_sets_errorState_and_stops(self):
        # Only the IP Geolocation key is configured, so its 401 leaves nothing to query.
        with self.harness(companyenrichment_api_key='', phonevalidation_api_key='') as h:
            h.route(r'abstractapi\.com', text=fixture_text('sfp_abstractapi/error_unauthorized.json'), code=401)

            self.assertEqual([], h.run('IP_ADDRESS', '166.171.248.255'))
            self.assertTrue(h.module.errorState)
            h.run('IP_ADDRESS', '8.8.8.8')
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_bad_key_or_quota_only_disables_that_api(self):
        # Each product has its own key and credits: a dead Company Enrichment key
        # must not stop IP geolocation or phone validation.
        for code in [401, 422]:
            with self.subTest(code=code), self.harness() as h:
                h.route(r'^https://companyenrichment\.', text=fixture_text('sfp_abstractapi/error_unauthorized.json'), code=code)
                h.route(IPGEO, json=fixture_json('sfp_abstractapi/ipgeo_166.171.248.255.json'))
                h.route(PHONE, json=fixture_json('sfp_abstractapi/phone_14152007986.json'))

                self.assertEqual([], h.run('DOMAIN_NAME', 'airbnb.com'))
                self.assertFalse(h.module.errorState)
                self.assertEqual([], h.run('DOMAIN_NAME', 'airbnb.org'))
                self.assertEqual(1, len([u for u in h.urls() if 'companyenrichment' in u]))

                h.run('IP_ADDRESS', '166.171.248.255')
                h.run('PHONE_NUMBER', '+14152007986')
                self.assertEqual(['San Jose, California, 95141, United States, North America',
                                  'California, United States'], h.data('GEOINFO'))
                self.assertEqual(3, len(h.requests))

    def test_handleEvent_every_configured_api_failing_sets_errorState(self):
        with self.harness() as h:
            h.route(r'abstractapi\.com', text=fixture_text('sfp_abstractapi/error_unauthorized.json'), code=401)

            h.run('DOMAIN_NAME', 'airbnb.com')
            h.run('PHONE_NUMBER', '+14152007986')
            self.assertFalse(h.module.errorState)
            h.run('IP_ADDRESS', '166.171.248.255')
            self.assertTrue(h.module.errorState)
            self.assertEqual(3, len(h.requests))

    def test_handleEvent_rate_limited_and_malformed_replies_emit_nothing(self):
        bodies = [dict(text=fixture_text('sfp_abstractapi/error_too_many_requests.json'), code=429),
                  dict(text='<html>Not Found</html>', code=404),
                  dict(text='not json'),
                  dict(json=['a'])]
        for body in bodies:
            with self.subTest(body=body), self.harness() as h:
                h.route(r'abstractapi\.com', **body)
                self.assertEqual([], h.run('IP_ADDRESS', '166.171.248.255'))
                self.assertFalse(h.module.errorState)

    def test_handleEvent_without_keys_makes_no_request(self):
        with self.harness(companyenrichment_api_key='', phonevalidation_api_key='', ipgeolocation_api_key='') as h:
            self.assertEqual([], h.run('IP_ADDRESS', '166.171.248.255'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)
