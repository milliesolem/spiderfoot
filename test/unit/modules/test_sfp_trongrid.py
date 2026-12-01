# Fixtures (test/unit/modules/fixtures/sfp_trongrid/):
#   account_TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t.json  https://api.trongrid.io/v1/accounts/TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t,
#                     the account of Tether's USDT TRC-20 contract, which holds TRX and tokens sent to it by
#                     mistake, as served on 2026-12-01. Trimmed to the fields the module reads and to six of
#                     its 516 TRC-20 entries: USDT, USDC, USDD and three airdropped tokens.
#   account_not_activated.json  the answer for an address that never received TRX (2026-12-01)
#   invalid_address.json        the HTTP 400 body for /v1/accounts/notanaddress (2026-12-01)
#   apikey_not_exists.json      the HTTP 401 body for an unknown TRON-PRO-API-KEY (2026-12-01)
#   rate_limited.json           the HTTP 429 example of the TronGrid V1 OpenAPI definition,
#                               https://developers.tron.network/reference/get-account-info-by-address (read 2026-12-01)
import unittest
from unittest.mock import call, patch

from modules.sfp_trongrid import TOKENS, sfp_trongrid
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

USDT = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
# made by an independent Base58Check encoder (version 0x41, a 20 byte hash)
UNUSED = 'TP6GUW2NzpKnywxFMZKEB3Qc6mZ5wWj4AH'
API = r'^https://api\.trongrid\.io/v1/accounts/'


class TestModuleTronGrid(unittest.TestCase):

    def test_opts(self):
        module = sfp_trongrid()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_trongrid()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_trongrid()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_trongrid()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, api_key=''):
        return ModuleHarness(sfp_trongrid, self.default_options,
                             opts=dict(self.default_options, api_key=api_key, pause=0))

    def test_handleEvent_reports_trx_and_stablecoin_balances(self):
        with self.harness() as h:
            h.route(API + USDT + '$', json=fixture_json(f'sfp_trongrid/account_{USDT}.json'))

            events = h.run('TRON_ADDRESS', USDT)

            self.assertEqual(['TRON_BALANCE'] * 4 + ['DESCRIPTION_ABSTRACT'], [e.eventType for e in events])
            # TRX first, then the known tokens in a fixed order; the airdropped tokens are left out.
            # This account holds the first USDD contract's token, not the current one's.
            self.assertEqual(['1098188.574831 TRX', '11361025.926159 USDT', '32454.644459 USDC',
                              '8053.242334354728912826 USDD (old)'], h.data('TRON_BALANCE'))
            # account_name is hex: 546574686572546f6b656e
            self.assertEqual(['Tron account name: TetherToken'], h.data('DESCRIPTION_ABSTRACT'))
            self.assertTrue(all(e.sourceEvent.eventType == 'TRON_ADDRESS' for e in events))

            req = h.requests[0]
            self.assertEqual(f'https://api.trongrid.io/v1/accounts/{USDT}', req['url'])
            self.assertNotIn('TRON-PRO-API-KEY', req['headers'])

    def test_handleEvent_sends_the_api_key_in_a_header(self):
        with self.harness(api_key='0000-key') as h:
            h.route(API, json=fixture_json(f'sfp_trongrid/account_{USDT}.json'))

            h.run('TRON_ADDRESS', USDT)

            req = h.requests[0]
            self.assertEqual('0000-key', req['headers']['TRON-PRO-API-KEY'])
            self.assertNotIn('0000-key', req['url'])

    def test_handleEvent_zero_balances(self):
        account = fixture_json(f'sfp_trongrid/account_{USDT}.json')
        # protobuf leaves zero values out: an account without "balance" holds 0 TRX
        account['data'][0] = {'address': account['data'][0]['address'],
                              'trc20': [{USDT: '0'}, {'TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8': '5'}]}
        with self.harness() as h:
            h.route(API, json=account)

            h.run('TRON_ADDRESS', USDT)

            self.assertEqual(['0.0 TRX', '0.000005 USDC'], h.data('TRON_BALANCE'))
            self.assertEqual([], h.data('DESCRIPTION_ABSTRACT'))

    def test_handleEvent_not_activated_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_trongrid/account_not_activated.json'))

            self.assertEqual([], h.run('TRON_ADDRESS', UNUSED))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_checks_each_address_once(self):
        with self.harness() as h:
            h.route(API, json=fixture_json(f'sfp_trongrid/account_{USDT}.json'))
            h.run('TRON_ADDRESS', USDT)
            h.run('TRON_ADDRESS', USDT)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_skips_invalid_addresses(self):
        with self.harness() as h:
            h.route(API, json=fixture_json(f'sfp_trongrid/account_{USDT}.json'))

            for data in ('notanaddress', USDT[:-1] + 'u', USDT.lower(), '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'):
                self.assertEqual([], h.run('TRON_ADDRESS', data))
            self.assertEqual([], h.requests)

    def test_handleEvent_bad_request_skips_only_that_address(self):
        with self.harness() as h:
            h.route(API + UNUSED, json=fixture_json('sfp_trongrid/invalid_address.json'), code=400)
            h.route(API, json=fixture_json(f'sfp_trongrid/account_{USDT}.json'))

            self.assertEqual([], h.run('TRON_ADDRESS', UNUSED))
            self.assertFalse(h.module.errorState)
            self.assertTrue(h.run('TRON_ADDRESS', USDT))

    def test_handleEvent_invalid_key_sets_errorState(self):
        with self.harness(api_key='bad') as h:
            h.route(API, json=fixture_json('sfp_trongrid/apikey_not_exists.json'), code=401)

            h.run('TRON_ADDRESS', USDT)
            h.run('TRON_ADDRESS', UNUSED)

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_rate_limit_is_retried_once(self):
        for code in (429, 403):
            with self.subTest(code=code), self.harness() as h, patch('modules.sfp_trongrid.time.sleep') as sleep:
                h.route(API, json=fixture_json('sfp_trongrid/rate_limited.json'), code=code, times=1)
                h.route(API, json=fixture_json(f'sfp_trongrid/account_{USDT}.json'))

                h.run('TRON_ADDRESS', USDT)

                self.assertEqual('1098188.574831 TRX', h.data('TRON_BALANCE')[0])
                self.assertFalse(h.module.errorState)
                self.assertEqual(2, len(h.requests))
                self.assertIn(call(1), sleep.call_args_list)

    def test_handleEvent_rate_limit_twice_sets_errorState(self):
        with self.harness() as h, patch('modules.sfp_trongrid.time.sleep'):
            h.route(API, json=fixture_json('sfp_trongrid/rate_limited.json'), code=429)

            h.run('TRON_ADDRESS', USDT)
            h.run('TRON_ADDRESS', UNUSED)

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_server_error_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text='<html>503 Service Unavailable</html>', code=503)

            self.assertEqual([], h.run('TRON_ADDRESS', USDT))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_malformed_or_unexpected_responses_emit_nothing(self):
        account = fixture_json(f'sfp_trongrid/account_{USDT}.json')['data'][0]
        cases = [
            dict(text='{"data":[{"address":"41a614f8'),
            dict(text=''),
            dict(json=[account]),
            dict(json={'data': [account], 'success': False}),
            dict(json={'data': {'0': account}, 'success': True}),
            dict(json={'data': ['x'], 'success': True}),
            dict(json={'data': [dict(account, balance='1098188574831')], 'success': True}),
            dict(json={'data': [dict(account, balance=-1)], 'success': True}),
            dict(json={'data': [dict(account, balance=1.5)], 'success': True}),
        ]
        for case in cases:
            with self.subTest(case=case), self.harness() as h:
                h.route(API, **case)
                self.assertEqual([], h.run('TRON_ADDRESS', USDT))
                self.assertFalse(h.module.errorState)

    def test_handleEvent_reports_current_and_old_usdd(self):
        # USDD's current contract (name() "Usdd Stablecoin") holds almost all of its supply;
        # the first one (name() "Decentralized USD") is told apart as "USDD (old)"
        answer = fixture_json(f'sfp_trongrid/account_{USDT}.json')
        answer['data'][0]['trc20'].append({'TXDk8mbtRbXeYuMNS83CfKPaYYT8XWv9Hz': '2500000000000000000000'})
        with self.harness() as h:
            h.route(API + USDT + '$', json=answer)

            h.run('TRON_ADDRESS', USDT)

            self.assertEqual(['2500.0 USDD', '8053.242334354728912826 USDD (old)'],
                             [b for b in h.data('TRON_BALANCE') if 'USDD' in b])

    def test_tokens(self):
        self.assertEqual(('USDD', 18), TOKENS['TXDk8mbtRbXeYuMNS83CfKPaYYT8XWv9Hz'])
        self.assertEqual(('USDD (old)', 18), TOKENS['TPYmHEhy5n8TCEfYGqW2rPxsghSfzghPDn'])
        self.assertEqual(['USDT', 'USDC', 'USDD', 'USDD (old)'], [symbol for symbol, _ in TOKENS.values()])

    def test_tokenBalances_ignores_malformed_entries(self):
        account = {'trc20': [
            'x', None, {USDT: 12}, {USDT: '-5'}, {USDT: '1e6'}, {'TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8': '１２'},
            {'TPYmHEhy5n8TCEfYGqW2rPxsghSfzghPDn': '1000000000000000000'},
        ]}
        self.assertEqual([('USDD (old)', 18, 10 ** 18)], sfp_trongrid.tokenBalances(account))
        self.assertEqual([], sfp_trongrid.tokenBalances({'trc20': None}))
        self.assertEqual([], sfp_trongrid.tokenBalances({}))

    def test_accountName(self):
        self.assertEqual('TetherToken', sfp_trongrid.accountName({'account_name': '546574686572546f6b656e'}))
        self.assertEqual('Çay', sfp_trongrid.accountName({'account_name': 'Çay'.encode().hex()}))
        for value in (None, '', 'zz', 'ff', '0a', 5, '20'):
            with self.subTest(value=value):
                self.assertIsNone(sfp_trongrid.accountName({'account_name': value}))
