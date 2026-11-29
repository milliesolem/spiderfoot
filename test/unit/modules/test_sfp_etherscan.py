# Fixtures (test/unit/modules/fixtures/sfp_etherscan/):
#   balance_ok.json       the example response of "Get Native Balance for an Address" in the Etherscan V2
#                         docs, https://docs.etherscan.io/api-reference/endpoint/balance (read 2026-11-29)
#   invalid_api_key.json  https://api.etherscan.io/v2/api?chainid=1&module=account&action=balance&...&apikey=BADKEY
#                         as served on 2026-11-29 (HTTP 200)
#   v1_deprecated.json    what the V1 endpoint https://api.etherscan.io/api?module=account&action=balance...
#                         the module used before returns since the V1 shutdown (HTTP 200, probed 2026-11-29)
#   rate_limit.json       the "Max rate limit" error from https://docs.etherscan.io/common-error-messages
import json
import unittest
from unittest.mock import call, patch

from modules.sfp_etherscan import sfp_etherscan
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

ADDRESS = '0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe'
API = r'^https://api\.etherscan\.io/v2/api\?'


class TestModuleEtherscan(unittest.TestCase):

    def test_opts(self):
        module = sfp_etherscan()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_etherscan()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_etherscan()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_etherscan()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_etherscan()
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

    def harness(self, api_key='k'):
        return ModuleHarness(sfp_etherscan, self.default_options,
                             opts=dict(self.default_options, api_key=api_key, pause=0))

    def test_formatBalance_is_exact(self):
        self.assertEqual('172774.397764084972158218', sfp_etherscan.formatBalance('172774397764084972158218'))
        self.assertEqual('0.0', sfp_etherscan.formatBalance('0'))
        self.assertEqual('0.000000000000000001', sfp_etherscan.formatBalance('1'))
        self.assertEqual('1.5', sfp_etherscan.formatBalance('1500000000000000000'))

    def test_handleEvent_reports_balance_from_v2_api(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_etherscan/balance_ok.json'))

            events = h.run('ETHEREUM_ADDRESS', ADDRESS)

            self.assertEqual(['ETHEREUM_BALANCE', 'RAW_RIR_DATA'], [e.eventType for e in events])
            self.assertEqual(['172774.397764084972158218 ETH'], h.data('ETHEREUM_BALANCE'))
            self.assertEqual(fixture_json('sfp_etherscan/balance_ok.json'), json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertTrue(all(e.sourceEvent.eventType == 'ETHEREUM_ADDRESS' for e in events))
            self.assertEqual([
                'https://api.etherscan.io/v2/api?chainid=1&module=account&action=balance'
                f'&address={ADDRESS}&tag=latest&apikey=k'
            ], h.urls())

    def test_handleEvent_checks_each_address_once(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_etherscan/balance_ok.json'))
            h.run('ETHEREUM_ADDRESS', ADDRESS)
            h.run('ETHEREUM_ADDRESS', ADDRESS)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_without_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('ETHEREUM_ADDRESS', ADDRESS))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_handleEvent_api_errors_set_errorState(self):
        # The rate limit is retried once after a pause, the others are not
        for fixture, requests in [('invalid_api_key.json', 1), ('v1_deprecated.json', 1), ('rate_limit.json', 2)]:
            with self.subTest(fixture=fixture), self.harness() as h, \
                    patch('modules.sfp_etherscan.time.sleep') as sleep:
                h.route(API, json=fixture_json(f'sfp_etherscan/{fixture}'))

                # Before the fix float("Invalid API Key (#err2)") raised out of handleEvent
                h.run('ETHEREUM_ADDRESS', ADDRESS)
                h.run('ETHEREUM_ADDRESS', '0xfefefefefefefefefefefefefefefefefefefefe')

                self.assertEqual([], h.emitted())
                self.assertTrue(h.module.errorState)
                self.assertEqual(requests, len(h.requests))
                if requests == 2:
                    self.assertIn(call(1), sleep.call_args_list)

    def test_handleEvent_rate_limit_is_retried_once(self):
        with self.harness() as h, patch('modules.sfp_etherscan.time.sleep') as sleep:
            h.route(API, json=fixture_json('sfp_etherscan/rate_limit.json'), times=1)
            h.route(API, json=fixture_json('sfp_etherscan/balance_ok.json'))

            h.run('ETHEREUM_ADDRESS', ADDRESS)

            self.assertEqual(['172774.397764084972158218 ETH'], h.data('ETHEREUM_BALANCE'))
            self.assertFalse(h.module.errorState)
            self.assertEqual(2, len(h.requests))
            self.assertIn(call(1), sleep.call_args_list)

    def test_handleEvent_malformed_or_failed_responses_emit_nothing(self):
        cases = [
            dict(text='{"status":"1","message":"OK","resu'),
            dict(json={'status': '1', 'message': 'OK', 'result': None}),
            dict(json={'status': '1', 'message': 'OK', 'result': 'Infinity'}),
            dict(json={'status': '1', 'message': 'OK', 'result': '-5'}),
            dict(json={'status': '0', 'message': 'NOTOK', 'result': 'Error! Invalid address format'}),
            dict(text=''),
        ]
        for case in cases:
            with self.subTest(case=case), self.harness() as h:
                h.route(API, **case)
                self.assertEqual([], h.run('ETHEREUM_ADDRESS', ADDRESS))
                self.assertFalse(h.module.errorState)

    def test_handleEvent_server_error_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text='<html>502 Bad Gateway</html>', code=502)
            self.assertEqual([], h.run('ETHEREUM_ADDRESS', ADDRESS))
            self.assertTrue(h.module.errorState)
