# Fixtures (sfp_textmagic/), taken on 2026-11-29:
#   lookup.json - built from the DoCarrierLookupResponse example values in
#   TextMagic's OpenAPI spec (https://docs.textmagic.com/swagger.json,
#   GET /api/v2/lookups/{phone}).
#   invalid_credentials.json - the HTTP 401 body rest.textmagic.com returned
#   to a live probe with bogus X-TM-Username / X-TM-Key headers.
import json

import unittest

from modules.sfp_textmagic import sfp_textmagic
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

OPTS = {'api_key_username': 'user', 'api_key': 'k', '_fetchtimeout': 5, '_useragent': 'SpiderFoot'}
LOOKUP = fixture_json('sfp_textmagic/lookup.json')


class TestModuleTextmagic(unittest.TestCase):

    def test_opts(self):
        module = sfp_textmagic()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_textmagic()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_textmagic()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_textmagic()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_textmagic()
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

    def harness(self, opts=None):
        return ModuleHarness(sfp_textmagic, self.default_options, opts={**OPTS, **(opts or {})},
                             target_value='+447860021130', target_type='PHONE_NUMBER')

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(opts={'api_key': ''}) as h:
            events = h.run('PHONE_NUMBER', '+447860021130')
        self.assertEqual([], events)
        self.assertEqual([], h.requests)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_carrier_lookup(self):
        with self.harness() as h:
            h.route(r'^https://rest\.textmagic\.com/api/v2/lookups/447860021130$', json=LOOKUP)
            events = h.run('PHONE_NUMBER', '+44 7860 021130')
        self.assertEqual([
            ('RAW_RIR_DATA', json.dumps(LOOKUP)),
            ('PHONE_NUMBER_TYPE', 'mobile'),
            ('PROVIDER_TELCO', 'Telefonica UK'),
        ], [(e.eventType, e.data) for e in events])
        headers = h.requests[0]['headers']
        self.assertEqual('user', headers['X-TM-Username'])
        self.assertEqual('k', headers['X-TM-Key'])

    def test_handleEvent_invalid_number_emits_nothing(self):
        with self.harness() as h:
            h.route(r'lookups/', json=dict(LOOKUP, valid=False))
            events = h.run('PHONE_NUMBER', '+447860021130')
        self.assertEqual([], events)

    def test_handleEvent_invalid_credentials_set_errorState(self):
        with self.harness() as h:
            errors = []
            h.module.error = errors.append
            h.route(r'lookups/', json=fixture_json('sfp_textmagic/invalid_credentials.json'), code=401)
            events = h.run('PHONE_NUMBER', '+447860021130')
            h.run('PHONE_NUMBER', '+12025550199')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(1, len(h.requests))
        self.assertIn('Invalid credentials', errors[0])

    def test_handleEvent_failures_emit_nothing(self):
        cases = [
            ('bad request', dict(json={'code': 400, 'message': 'Validation Failed'}, code=400)),
            ('rate limited', dict(text='', code=429)),
            ('malformed json', dict(text='<html>oops</html>')),
            ('no type or carrier', dict(json={'valid': True})),
        ]
        for name, kwargs in cases:
            with self.subTest(case=name):
                with self.harness() as h:
                    h.module.error = lambda *a, **kw: None
                    h.route(r'lookups/', **kwargs)
                    events = h.run('PHONE_NUMBER', '+447860021130')
                self.assertEqual([], events)
                self.assertFalse(h.module.errorState)

    def test_handleEvent_skips_duplicates(self):
        with self.harness() as h:
            h.route(r'lookups/', json=LOOKUP)
            h.run('PHONE_NUMBER', '+447860021130')
            events = h.run('PHONE_NUMBER', '+447860021130')
        self.assertEqual([], events)
        self.assertEqual(1, len(h.requests))
