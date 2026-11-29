# Fixtures (sfp_twilio/), taken on 2026-11-29:
#   caller_name.json - the response example from Twilio's Lookup v2 Caller
#   Name docs (https://www.twilio.com/docs/lookup/v2-api/caller-name).
#   auth_error.json - the HTTP 401 body lookups.twilio.com returned to a live
#   probe of /v2/PhoneNumbers/+12025550199?Fields=caller_name with a bogus SID.
import base64
import json

import unittest

from modules.sfp_twilio import sfp_twilio
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

OPTS = {'api_key_account_sid': 'ACsid', 'api_key_auth_token': 'token', '_useragent': 'SpiderFoot', '_fetchtimeout': 5}
CALLER = fixture_json('sfp_twilio/caller_name.json')
URL = r'^https://lookups\.twilio\.com/v2/PhoneNumbers/%2B14159929960\?Fields=caller_name$'


class TestModuletwilio(unittest.TestCase):

    def test_opts(self):
        module = sfp_twilio()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_twilio()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_twilio()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_twilio()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_twilio()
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

    def harness(self, opts=None):
        return ModuleHarness(sfp_twilio, self.default_options, opts={**OPTS, **(opts or {})},
                             target_value='+14159929960', target_type='PHONE_NUMBER')

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(opts={'api_key_auth_token': ''}) as h:
            events = h.run('PHONE_NUMBER', '+14159929960')
        self.assertEqual([], events)
        self.assertEqual([], h.requests)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_consumer_caller_name(self):
        with self.harness() as h:
            h.route(URL, json=CALLER)
            events = h.run('PHONE_NUMBER', '+1 (415) 992-9960')
        self.assertEqual([
            ('RAW_RIR_DATA', json.dumps(CALLER)),
            ('HUMAN_NAME', 'Sergio Suarez'),
        ], [(e.eventType, e.data) for e in events])
        expected = 'Basic ' + base64.b64encode(b'ACsid:token').decode()
        self.assertEqual(expected, h.requests[0]['headers']['Authorization'])

    def test_handleEvent_business_caller_name(self):
        body = dict(CALLER, caller_name={'caller_name': 'SPIDERFOOT LLC', 'caller_type': 'BUSINESS', 'error_code': None})
        with self.harness() as h:
            h.route(URL, json=body)
            events = h.run('PHONE_NUMBER', '+14159929960')
        self.assertEqual([('COMPANY_NAME', 'SPIDERFOOT LLC')], [(e.eventType, e.data) for e in events[1:]])

    def test_handleEvent_no_caller_name_emits_nothing(self):
        cases = [
            ('non-US number', dict(CALLER, caller_name={'caller_name': None, 'caller_type': None, 'error_code': None})),
            ('caller name error', dict(CALLER, caller_name={'caller_name': None, 'caller_type': None, 'error_code': 60600})),
            ('field not returned', dict(CALLER, caller_name=None)),
            ('invalid number', dict(CALLER, valid=False)),
        ]
        for name, body in cases:
            with self.subTest(case=name):
                with self.harness() as h:
                    h.route(URL, json=body)
                    events = h.run('PHONE_NUMBER', '+14159929960')
                self.assertEqual([], events)

    def test_handleEvent_auth_error_sets_errorState(self):
        with self.harness() as h:
            h.module.error = lambda *a, **kw: None
            h.route(r'lookups\.twilio\.com', json=fixture_json('sfp_twilio/auth_error.json'), code=401)
            events = h.run('PHONE_NUMBER', '+14159929960')
            h.run('PHONE_NUMBER', '+12025550199')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(1, len(h.requests))

    def test_handleEvent_failures_emit_nothing(self):
        cases = [
            ('not found', dict(text='', code=404)),
            ('rate limited', dict(text='', code=429)),
            ('malformed json', dict(text='<html>oops</html>')),
        ]
        for name, kwargs in cases:
            with self.subTest(case=name):
                with self.harness() as h:
                    h.module.error = lambda *a, **kw: None
                    h.route(r'lookups\.twilio\.com', **kwargs)
                    events = h.run('PHONE_NUMBER', '+14159929960')
                self.assertEqual([], events)
                self.assertFalse(h.module.errorState)
