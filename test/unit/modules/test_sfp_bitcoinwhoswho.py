# Fixtures (test/unit/modules/fixtures/sfp_bitcoinwhoswho/):
#   Bitcoin Who's Who documents its endpoint (https://www.bitcoinwhoswho.com/api, read 2026-11-29) but
#   publishes no example response, and no key was available, so the JSON fixtures are placeholder
#   records in the shape the module parses: a top-level "scams" list. The address is the example
#   address used throughout that API page.
#   scam_reported.json  two placeholder scam reports
#   scam_none.json      no reports
#   home_redirect.html  trimmed home page: with an unknown key the API answers 302 to http://bitcoinwhoswho.com/,
#                       which fetchUrl follows to this page (probed 2026-11-29)
import json
import unittest

from modules.sfp_bitcoinwhoswho import sfp_bitcoinwhoswho
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

ADDRESS = '1MX96CwmUJABMwAiU4PjSxjm1Avr2cDHPd'
API = r'^https://www\.bitcoinwhoswho\.com/api/scam/'


class TestModuleBitcoinwhoswho(unittest.TestCase):

    def test_opts(self):
        module = sfp_bitcoinwhoswho()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_bitcoinwhoswho()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_bitcoinwhoswho()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_bitcoinwhoswho()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_bitcoinwhoswho()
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

    def harness(self, api_key='testkey'):
        return ModuleHarness(sfp_bitcoinwhoswho, self.default_options,
                             opts=dict(self.default_options, api_key=api_key))

    def test_handleEvent_reported_address_is_malicious(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_bitcoinwhoswho/scam_reported.json'))

            events = h.run('BITCOIN_ADDRESS', ADDRESS)

            self.assertEqual(['MALICIOUS_BITCOIN_ADDRESS', 'RAW_RIR_DATA'], [e.eventType for e in events])
            self.assertEqual([
                f"Bitcoin Who's Who [{ADDRESS}] 2 scam report(s)\n"
                f"<SFURL>https://www.bitcoinwhoswho.com/address/{ADDRESS}</SFURL>"
            ], h.data('MALICIOUS_BITCOIN_ADDRESS'))
            self.assertEqual(fixture_json('sfp_bitcoinwhoswho/scam_reported.json'), json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertTrue(all(e.sourceEvent.eventType == 'BITCOIN_ADDRESS' for e in events))
            self.assertEqual([f'https://www.bitcoinwhoswho.com/api/scam/testkey?address={ADDRESS}'], h.urls())

    def test_handleEvent_checks_each_address_once(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_bitcoinwhoswho/scam_reported.json'))
            h.run('BITCOIN_ADDRESS', ADDRESS)
            h.run('BITCOIN_ADDRESS', ADDRESS)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_no_reports_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_bitcoinwhoswho/scam_none.json'))

            self.assertEqual([], h.run('BITCOIN_ADDRESS', ADDRESS))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text='{"scams": [{"id": ')

            self.assertEqual([], h.run('BITCOIN_ADDRESS', ADDRESS))

    def test_handleEvent_invalid_key_redirect_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_bitcoinwhoswho/home_redirect.html'),
                    realurl='https://www.bitcoinwhoswho.com/')

            h.run('BITCOIN_ADDRESS', ADDRESS)
            h.run('BITCOIN_ADDRESS', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa')

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_refused_request_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text='Forbidden', code=403)

            self.assertEqual([], h.run('BITCOIN_ADDRESS', ADDRESS))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_without_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('BITCOIN_ADDRESS', ADDRESS))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)
