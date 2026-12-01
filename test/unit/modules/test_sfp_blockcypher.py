# Fixtures (test/unit/modules/fixtures/sfp_blockcypher/), captured from api.blockcypher.com on 2026-12-01:
#   ltc_MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs.json   https://api.blockcypher.com/v1/ltc/main/addrs/<address>/balance for
#   doge_DJwRnafcjDbzqWM5vsCphuyQuTc2QB3a8F.json  the Tor Project's Litecoin and Dogecoin donation addresses
#                                                 (donate.torproject.org/cryptocurrency)
#   dash_XnT33zjrFKjt3ymfyQZs2FPiKNer3WVj14.json  the same for the Dash address with the largest balance in
#                                                 Blockchair's address list that day
#   ltc_ltc1q9rdvumx0mavukxucqvktt6v80dl074cxdu3gc5.json  a Litecoin SegWit address that was never used
#   wallet_not_found.json                         the HTTP 404 body for /v1/ltc/main/addrs/notanaddress/balance
#   limits_reached.json                           the HTTP 429 body, returned once the free tier's limit is used up
#                                                 and for a token BlockCypher does not know
import unittest

from modules.sfp_blockcypher import sfp_blockcypher
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

LTC = 'MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs'
LTC_SEGWIT = 'ltc1q9rdvumx0mavukxucqvktt6v80dl074cxdu3gc5'
DOGE = 'DJwRnafcjDbzqWM5vsCphuyQuTc2QB3a8F'
DASH = 'XnT33zjrFKjt3ymfyQZs2FPiKNer3WVj14'
API = r'^https://api\.blockcypher\.com/v1/'


class TestModuleBlockCypher(unittest.TestCase):

    def test_opts(self):
        module = sfp_blockcypher()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_blockcypher()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_blockcypher()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_blockcypher()
        self.assertIsInstance(module.producedEvents(), list)

    def test_events(self):
        module = sfp_blockcypher()
        self.assertEqual(['LITECOIN_ADDRESS', 'DOGECOIN_ADDRESS', 'DASH_ADDRESS'], module.watchedEvents())
        self.assertEqual(['LITECOIN_BALANCE', 'DOGECOIN_BALANCE', 'DASH_BALANCE'], module.producedEvents())

    def harness(self, api_key=''):
        return ModuleHarness(sfp_blockcypher, self.default_options,
                             opts=dict(self.default_options, api_key=api_key, pause=0))

    def test_handleEvent_reports_balance_of_each_coin(self):
        for event_type, chain, address, expected in [
                ('LITECOIN_ADDRESS', 'ltc', LTC, '8.20601394 LTC'),
                ('DOGECOIN_ADDRESS', 'doge', DOGE, '2695.39811745 DOGE'),
                ('DASH_ADDRESS', 'dash', DASH, '992908.2318309 DASH')]:
            with self.subTest(chain=chain), self.harness() as h:
                h.route(API + chain + '/main/addrs/' + address + '/balance$',
                        json=fixture_json(f'sfp_blockcypher/{chain}_{address}.json'))

                events = h.run(event_type, address)

                balance_type = event_type.replace('_ADDRESS', '_BALANCE')
                self.assertEqual([balance_type], [e.eventType for e in events])
                self.assertEqual([expected], h.data(balance_type))
                self.assertEqual(event_type, events[0].sourceEvent.eventType)
                self.assertEqual([f'https://api.blockcypher.com/v1/{chain}/main/addrs/{address}/balance'], h.urls())

    def test_handleEvent_reports_zero_balance_and_lower_cases_segwit(self):
        with self.harness() as h:
            h.route(API + 'ltc/main/addrs/' + LTC_SEGWIT + '/balance$',
                    json=fixture_json(f'sfp_blockcypher/ltc_{LTC_SEGWIT}.json'))

            h.run('LITECOIN_ADDRESS', LTC_SEGWIT.upper())

            self.assertEqual(['0.0 LTC'], h.data('LITECOIN_BALANCE'))
            self.assertEqual([f'https://api.blockcypher.com/v1/ltc/main/addrs/{LTC_SEGWIT}/balance'], h.urls())

    def test_handleEvent_sends_the_token_when_set(self):
        with self.harness(api_key='0123abcd') as h:
            h.route(API, json=fixture_json(f'sfp_blockcypher/ltc_{LTC}.json'))

            h.run('LITECOIN_ADDRESS', LTC)

            self.assertEqual(['8.20601394 LTC'], h.data('LITECOIN_BALANCE'))
            self.assertEqual([f'https://api.blockcypher.com/v1/ltc/main/addrs/{LTC}/balance?token=0123abcd'], h.urls())
            # what sflib logs of that URL
            self.assertNotIn('0123abcd', h.sf.removeUrlCreds(h.urls()[0]))

    def test_handleEvent_checks_each_address_once(self):
        with self.harness() as h:
            h.route(API, json=fixture_json(f'sfp_blockcypher/ltc_{LTC_SEGWIT}.json'))

            h.run('LITECOIN_ADDRESS', LTC_SEGWIT)
            h.run('LITECOIN_ADDRESS', LTC_SEGWIT.upper())

            self.assertEqual(1, len(h.requests))
            self.assertEqual(1, len(h.emitted()))

    def test_handleEvent_skips_invalid_addresses_and_other_events(self):
        with self.harness() as h:
            h.route(API, json=fixture_json(f'sfp_blockcypher/ltc_{LTC}.json'))

            # a Dogecoin address is not a Litecoin address, and a broken checksum is not one at all
            self.assertEqual([], h.run('LITECOIN_ADDRESS', DOGE))
            self.assertEqual([], h.run('LITECOIN_ADDRESS', LTC[:-1] + 't'))
            self.assertEqual([], h.run('LITECOIN_ADDRESS', '../../btc/main'))
            self.assertEqual([], h.run('BITCOIN_ADDRESS', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'))
            self.assertEqual([], h.requests)

    def test_handleEvent_not_found_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_blockcypher/wallet_not_found.json'), code=404)

            self.assertEqual([], h.run('LITECOIN_ADDRESS', LTC))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rate_limit_sets_errorState(self):
        for api_key in ('', 'unknowntoken'):
            with self.subTest(api_key=api_key), self.harness(api_key=api_key) as h:
                h.route(API, json=fixture_json('sfp_blockcypher/limits_reached.json'), code=429)

                h.run('LITECOIN_ADDRESS', LTC)
                h.run('DOGECOIN_ADDRESS', DOGE)

                self.assertEqual([], h.emitted())
                self.assertTrue(h.module.errorState)
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_server_error_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text='<html>502 Bad Gateway</html>', code=502)

            self.assertEqual([], h.run('LITECOIN_ADDRESS', LTC))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_malformed_or_unexpected_responses_emit_nothing(self):
        answer = fixture_json(f'sfp_blockcypher/ltc_{LTC}.json')
        cases = [
            dict(text='{"address": "MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs", "final_bal'),
            dict(text=''),
            dict(json=[answer]),
            dict(json=dict(answer, address=LTC_SEGWIT)),
            dict(json=dict(answer, final_balance='820601394')),
            dict(json=dict(answer, final_balance=8.2)),
            dict(json=dict(answer, final_balance=-1)),
            dict(json=dict(answer, final_balance=True)),
            dict(json={k: v for k, v in answer.items() if k != 'final_balance'}),
        ]
        for case in cases:
            with self.subTest(case=case), self.harness() as h:
                h.route(API, **case)
                self.assertEqual([], h.run('LITECOIN_ADDRESS', LTC))
                self.assertFalse(h.module.errorState)

    def test_handleEvent_unreachable_emits_nothing(self):
        # unrouted: the empty failure response fetchUrl gives when the site is down
        with self.harness() as h:
            self.assertEqual([], h.run('LITECOIN_ADDRESS', LTC))
            self.assertFalse(h.module.errorState)
