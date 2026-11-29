# Fixtures (test/unit/modules/fixtures/sfp_hostio/):
#   full_google.com.json      the /api/full/google.com example reply from https://host.io/docs, 2026-11-29
#   error_unknown_token.json  real HTTP 403 body of https://host.io/api/full/example.com with a bad token, 2026-11-29
#   error_token_required.json real HTTP 400 body of the same request without a token, 2026-11-29
#   error_not_found.json      documented HTTP 404 body for a domain without data (https://host.io/docs)
import unittest

from modules.sfp_hostio import sfp_hostio
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

FULL = r'^https://host\.io/api/full/'


class TestModuleHostio(unittest.TestCase):

    def test_opts(self):
        module = sfp_hostio()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_hostio()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_hostio()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_hostio()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_hostio()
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
        return ModuleHarness(sfp_hostio, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', **opts},
                             target_value='google.com', target_type='INTERNET_NAME')

    def test_handleEvent_domain_emits_addresses_geo_and_web_details(self):
        with self.harness() as h:
            h.route(FULL + r'google\.com$', json=fixture_json('sfp_hostio/full_google.com.json'))

            events = h.run('DOMAIN_NAME', 'google.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual('Bearer k', h.requests[0]['headers']['Authorization'])
            self.assertEqual(['IP_ADDRESS', 'PHYSICAL_COORDINATES', 'GEOINFO',
                              'IPV6_ADDRESS', 'PHYSICAL_COORDINATES', 'GEOINFO',
                              'WEBSERVER_TECHNOLOGY', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'],
                             [e.eventType for e in events])
            self.assertEqual(['216.58.193.68'], h.data('IP_ADDRESS'))
            self.assertEqual(['2607:f8b0:400a:803::200e'], h.data('IPV6_ADDRESS'))
            self.assertEqual(['47.6062,-122.3321', '37.4056,-122.0775'], h.data('PHYSICAL_COORDINATES'))
            self.assertEqual(['Seattle, Washington, US', 'Mountain View, California, US'], h.data('GEOINFO'))
            self.assertEqual(['gws'], h.data('WEBSERVER_TECHNOLOGY'))
            self.assertEqual(['Google'], h.data('DESCRIPTION_ABSTRACT'))
            # Location events hang off the address they describe.
            self.assertEqual('216.58.193.68', h.emitted('GEOINFO')[0].sourceEvent.data)
            self.assertEqual('google.com', h.emitted('IP_ADDRESS')[0].sourceEvent.data)

    def test_handleEvent_related_emails_and_analytics_id(self):
        data = fixture_json('sfp_hostio/full_google.com.json')
        # Fields documented under /api/domains/:field (email, googleanalytics).
        data['related']['email'] = [{'value': 'admin@google.com', 'count': 12}, {'value': 'not-an-email', 'count': 1}]
        data['web']['googleanalytics'] = 'UA-61330992'
        with self.harness() as h:
            h.route(FULL, json=data)

            h.run('DOMAIN_NAME', 'google.com')

            self.assertEqual(['admin@google.com'], h.data('EMAILADDR'))
            self.assertEqual(['UA-61330992'], h.data('WEB_ANALYTICS_ID'))

    def test_handleEvent_unknown_domain_404_emits_nothing(self):
        with self.harness() as h:
            h.route(FULL, text=fixture_text('sfp_hostio/error_not_found.json'), code=404)

            self.assertEqual([], h.run('DOMAIN_NAME', 'example.example'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_bad_token_sets_errorState(self):
        for name, code in [('error_unknown_token.json', 403), ('error_token_required.json', 400)]:
            with self.subTest(code=code), self.harness() as h:
                h.route(FULL, text=fixture_text(f'sfp_hostio/{name}'), code=code)

                self.assertEqual([], h.run('DOMAIN_NAME', 'google.com'))
                self.assertTrue(h.module.errorState)
                h.run('DOMAIN_NAME', 'spiderfoot.net')
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_malformed_or_empty_reply_emits_nothing(self):
        for body in [dict(text='<html></html>'), dict(json=[]), dict(json={}), dict(text=None, code=None)]:
            with self.subTest(body=body), self.harness() as h:
                h.route(FULL, **body)
                self.assertEqual([], h.run('DOMAIN_NAME', 'google.com'))

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'google.com'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)
