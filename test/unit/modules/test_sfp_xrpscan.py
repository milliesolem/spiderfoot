# Fixtures (test/unit/modules/fixtures/sfp_xrpscan/), from https://api.xrpscan.com/api/v1/account/<address>
# on 2026-12-01:
#   account_rEb8TK3gBgk5auZkwc6sHnwrGVJH8DuaLh.json  a Binance deposit account, which XRPSCAN names, and which
#                                                     Poloniex activated
#   account_not_found.json  the HTTP 200 answer for an address that was never funded
#   invalid_address.txt     the HTTP 404 body for /account/notanaddress
import unittest
from unittest.mock import call, patch

from modules.sfp_xrpscan import sfp_xrpscan
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

BINANCE = 'rEb8TK3gBgk5auZkwc6sHnwrGVJH8DuaLh'
# made by an independent encoder (XRP alphabet, version 0x00)
UNFUNDED = 'rDgFMksSexnTiLeqmKbv6W9NcLCmRGfnQm'
API = r'^https://api\.xrpscan\.com/api/v1/account/'


class TestModuleXrpscan(unittest.TestCase):

    def test_opts(self):
        module = sfp_xrpscan()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_xrpscan()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_xrpscan()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_xrpscan()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self):
        return ModuleHarness(sfp_xrpscan, self.default_options, opts=dict(self.default_options, pause=0))

    def test_handleEvent_reports_balance_and_names(self):
        with self.harness() as h:
            h.route(API + BINANCE + '$', json=fixture_json(f'sfp_xrpscan/account_{BINANCE}.json'))

            events = h.run('XRP_ADDRESS', BINANCE)

            self.assertEqual(['XRP_BALANCE', 'DESCRIPTION_ABSTRACT', 'DESCRIPTION_ABSTRACT'],
                             [e.eventType for e in events])
            self.assertEqual(['18671.365258 XRP'], h.data('XRP_BALANCE'))
            self.assertEqual(['XRPSCAN account name: Binance (binance.com, verified)',
                              'XRP account activated by Poloniex (poloniex.com)'], h.data('DESCRIPTION_ABSTRACT'))
            # the parent's address is not reported, so it is not looked up in turn
            self.assertFalse([e for e in events if 'rDCgaaSBAWYfsxUYhCk1n26Na7x8PQGmkq' in e.data])
            self.assertTrue(all(e.sourceEvent.eventType == 'XRP_ADDRESS' for e in events))
            self.assertEqual([f'https://api.xrpscan.com/api/v1/account/{BINANCE}'], h.urls())

    def test_handleEvent_account_without_names(self):
        account = fixture_json(f'sfp_xrpscan/account_{BINANCE}.json')
        account.update(accountName=None, parentName={'name': ' ', 'account': 'x'})
        with self.harness() as h:
            h.route(API, json=account)

            events = h.run('XRP_ADDRESS', BINANCE)

            self.assertEqual(['XRP_BALANCE'], [e.eventType for e in events])

    def test_describeName(self):
        self.assertEqual('Binance (binance.com, verified)',
                         sfp_xrpscan.describeName({'name': 'Binance', 'domain': 'binance.com', 'verified': True}))
        self.assertEqual('Bitstamp', sfp_xrpscan.describeName({'name': ' Bitstamp ', 'domain': '', 'verified': 'yes'}))
        for info in (None, 'Binance', {}, {'name': 5}, {'name': ''}):
            with self.subTest(info=info):
                self.assertIsNone(sfp_xrpscan.describeName(info))

    def test_handleEvent_checks_each_address_once(self):
        with self.harness() as h:
            h.route(API, json=fixture_json(f'sfp_xrpscan/account_{BINANCE}.json'))
            h.run('XRP_ADDRESS', BINANCE)
            h.run('XRP_ADDRESS', BINANCE)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_unfunded_account_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_xrpscan/account_not_found.json'))

            self.assertEqual([], h.run('XRP_ADDRESS', UNFUNDED))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_skips_invalid_addresses(self):
        with self.harness() as h:
            for data in ('notanaddress', BINANCE[:-1] + 'j', BINANCE.lower(), '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'):
                self.assertEqual([], h.run('XRP_ADDRESS', data))
            self.assertEqual([], h.requests)

    def test_handleEvent_invalid_address_answer_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_xrpscan/invalid_address.txt'), code=404)

            self.assertEqual([], h.run('XRP_ADDRESS', BINANCE))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_answer_for_another_account_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json(f'sfp_xrpscan/account_{BINANCE}.json'))

            self.assertEqual([], h.run('XRP_ADDRESS', UNFUNDED))

    def test_handleEvent_rate_limit_is_retried_once(self):
        with self.harness() as h, patch('modules.sfp_xrpscan.time.sleep') as sleep:
            h.route(API, text='Too Many Requests', code=429, times=1)
            h.route(API, json=fixture_json(f'sfp_xrpscan/account_{BINANCE}.json'))

            h.run('XRP_ADDRESS', BINANCE)

            self.assertEqual(['18671.365258 XRP'], h.data('XRP_BALANCE'))
            self.assertFalse(h.module.errorState)
            self.assertIn(call(1), sleep.call_args_list)

    def test_handleEvent_rate_limit_twice_sets_errorState(self):
        with self.harness() as h, patch('modules.sfp_xrpscan.time.sleep'):
            h.route(API, text='Too Many Requests', code=429)

            h.run('XRP_ADDRESS', BINANCE)
            h.run('XRP_ADDRESS', UNFUNDED)

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_server_error_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text='<html>502 Bad Gateway</html>', code=502)

            self.assertEqual([], h.run('XRP_ADDRESS', BINANCE))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_malformed_or_unexpected_responses_emit_nothing(self):
        account = fixture_json(f'sfp_xrpscan/account_{BINANCE}.json')
        cases = [
            dict(text='{"sequence":568925,"xrpBalance":"18671.3'),
            dict(text=''),
            dict(json=[account]),
            dict(json=dict(account, Balance=18671365258)),
            dict(json=dict(account, Balance='18671.365258')),
            dict(json=dict(account, Balance='-1')),
            dict(json={k: v for k, v in account.items() if k != 'Balance'}),
        ]
        for case in cases:
            with self.subTest(case=case), self.harness() as h:
                h.route(API, **case)
                self.assertEqual([], h.run('XRP_ADDRESS', BINANCE))
                self.assertFalse(h.module.errorState)
