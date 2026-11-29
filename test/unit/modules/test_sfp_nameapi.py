# Fixtures (test/unit/modules/fixtures/sfp_nameapi/), taken 2026-11-29:
#   disposable_yes.json / disposable_unknown.json  output examples of
#       https://www.nameapi.org/en/developer/manuals/rest-web-services/53/web-services/disposable-email-address-detector/
#   error_bad_key_syntax.json   real HTTP 400 fault of api.nameapi.org/rest/v5.3/... for apiKey=invalid
#   error_no_such_account.json  real HTTP 401 fault of the same endpoint for a well-formed unknown key
import unittest

from modules.sfp_nameapi import sfp_nameapi
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text

API = r'^https://api\.nameapi\.org/rest/v5\.3/email/disposableemailaddressdetector\?apiKey=nk&emailAddress='


class TestModuleNameapi(unittest.TestCase):

    def test_opts(self):
        module = sfp_nameapi()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_nameapi()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_nameapi()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_nameapi()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_nameapi()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'EMAILADDR'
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
        return ModuleHarness(sfp_nameapi, self.default_options,
                             opts={**self.default_options, 'api_key': 'nk', **opts},
                             target_value='mailinator.com', target_type='INTERNET_NAME')

    def test_handleEvent_disposable_address_is_flagged(self):
        with self.harness() as h:
            h.route(API + r'test%40mailinator\.com$', text=fixture_text('sfp_nameapi/disposable_yes.json'))

            h.run('EMAILADDR', 'test@mailinator.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['test@mailinator.com'], h.data('EMAILADDR_DISPOSABLE'))
            self.assertEqual(["{'disposable': 'YES'}"], h.data('RAW_RIR_DATA'))
            for e in h.emitted():
                self.assertEqual('test@mailinator.com', e.sourceEvent.data)

    def test_handleEvent_not_disposable_emits_nothing(self):
        for body in [fixture_text('sfp_nameapi/disposable_unknown.json'), '{"disposable" : "NO"}', '{"disposable": ', '[]']:
            with self.subTest(body=body):
                with self.harness() as h:
                    h.route(API, text=body)

                    h.run('EMAILADDR', 'bill@microsoft.com')

                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)

    def test_handleEvent_invalid_input_is_not_fatal(self):
        body = '{"faultCause":"BadRequest","blame":"CLIENT","message":"Not a valid email address: >>>x<<<!",' \
               '"applicationErrorCode":"1100","httpStatusCode":400,"httpStatusMeaning":"Bad Request"}'
        with self.harness() as h:
            h.route(API, text=body, code=400)

            h.run('EMAILADDR', 'x')

            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rejected_key_sets_errorState(self):
        for code, fixture in [(400, 'error_bad_key_syntax.json'), (401, 'error_no_such_account.json')]:
            with self.subTest(code=code):
                with self.harness() as h:
                    h.route(API, text=fixture_text(f'sfp_nameapi/{fixture}'), code=code)

                    h.run('EMAILADDR', 'test@mailinator.com')
                    h.run('EMAILADDR', 'other@mailinator.com')

                    self.assertTrue(h.module.errorState)
                    self.assertEqual([], h.emitted())
                    self.assertEqual(1, len(h.requests))

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            h.run('EMAILADDR', 'test@mailinator.com')

            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)

    def test_handleEvent_skips_duplicate_address(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_nameapi/disposable_yes.json'))

            h.run('EMAILADDR', 'test@mailinator.com')
            h.run('EMAILADDR', 'test@mailinator.com')

            self.assertEqual(1, len(h.requests))
