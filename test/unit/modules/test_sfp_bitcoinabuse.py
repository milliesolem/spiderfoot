# BitcoinAbuse joined Chainabuse in 2023; the module now queries the Chainabuse API.
# Fixtures (test/unit/modules/fixtures/sfp_bitcoinabuse/):
#   reports_12QeMLzSrB8XH8FvEzPMVoRxVAzTr5XM2y.json  a ReportsResponse ({"reports": [...], "count": n}) whose first
#                     report is the ReportPayload example of the Chainabuse OpenAPI definition at
#                     https://docs.chainabuse.com/reference/reports-1 (read 2026-11-29). The second and third
#                     reports were added on the same schema: one more report on the address, and one that only
#                     names a placeholder address, which the module must not count.
#   reports_empty.json         the same envelope with no reports
#   invalid_credentials.json   the HTTP 401 body https://api.chainabuse.com/v0/reports returns without a valid
#                              key (probed 2026-11-29)
# The tests of the other chains reuse the reports fixture with its addresses replaced; the chain names are
# ChainKind in the same OpenAPI definition (read 2026-12-01).
import base64
import copy
import json
import unittest

from modules.sfp_bitcoinabuse import sfp_bitcoinabuse
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

ADDRESS = '12QeMLzSrB8XH8FvEzPMVoRxVAzTr5XM2y'
GENESIS = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'
# Tether's USDT TRC-20 contract; the EIP-55 example address; the Tor Project's Litecoin donation address
TRON = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
ETHEREUM = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed'
LITECOIN = 'MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs'
# one TON wallet (tether-treasury.ton) in its non-bounceable, bounceable and raw forms
TON = 'UQAj-peZGPH-cC25EAv4Q-h8cBXszTmkch6ba6wXC8BM40qt'
TON_BOUNCEABLE = 'EQAj-peZGPH-cC25EAv4Q-h8cBXszTmkch6ba6wXC8BM4xdo'
TON_RAW = '0:23fa979918f1fe702db9100bf843e87c7015eccd39a4721e9b6bac170bc04ce3'
API = r'^https://api\.chainabuse\.com/v0/reports\?'


class TestModuleBitcoinAbuse(unittest.TestCase):

    def test_opts(self):
        module = sfp_bitcoinabuse()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_bitcoinabuse()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_bitcoinabuse()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_bitcoinabuse()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "404"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_bitcoinabuse()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["401", "402", "403", "429", "500", "502", "503"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_bitcoinabuse()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_bitcoinabuse()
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

    def harness(self, api_key='ca_testkey'):
        return ModuleHarness(sfp_bitcoinabuse, self.default_options,
                             opts=dict(self.default_options, api_key=api_key))

    def test_handleEvent_reported_address_is_malicious(self):
        with self.harness() as h:
            h.route(API, json=fixture_json(f'sfp_bitcoinabuse/reports_{ADDRESS}.json'))

            events = h.run('BITCOIN_ADDRESS', ADDRESS)

            self.assertEqual(['MALICIOUS_BITCOIN_ADDRESS', 'RAW_RIR_DATA'], [e.eventType for e in events])
            self.assertEqual([
                f"Chainabuse [{ADDRESS}] 2 report(s): RUG_PULL, SEXTORTION\n"
                f"<SFURL>https://chainabuse.com/address/{ADDRESS}?chain=BTC</SFURL>"
            ], h.data('MALICIOUS_BITCOIN_ADDRESS'))
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual(3, raw['count'])
            self.assertEqual('52907745-7672-470e-a803-a2f8feb52944', raw['reports'][0]['id'])
            self.assertTrue(all(e.sourceEvent.eventType == 'BITCOIN_ADDRESS' for e in events))

            req = h.requests[0]
            self.assertEqual(f'https://api.chainabuse.com/v0/reports?address={ADDRESS}&chain=BTC&perPage=50', req['url'])
            # Basic auth with the API key as username and password
            self.assertEqual('Basic ' + base64.b64encode(b'ca_testkey:ca_testkey').decode(), req['headers']['Authorization'])
            self.assertEqual('application/json', req['headers']['Accept'])

    def test_handleEvent_report_total_comes_from_count_beyond_the_first_page(self):
        page = fixture_json(f'sfp_bitcoinabuse/reports_{ADDRESS}.json')
        page['reports'] = [dict(page['reports'][1], id=f'00000000-0000-4000-8000-{i:012d}') for i in range(50)]
        page['count'] = 73
        with self.harness() as h:
            h.route(API, json=page)

            h.run('BITCOIN_ADDRESS', ADDRESS)

            self.assertEqual([
                f"Chainabuse [{ADDRESS}] 73 report(s): SEXTORTION\n"
                f"<SFURL>https://chainabuse.com/address/{ADDRESS}?chain=BTC</SFURL>"
            ], h.data('MALICIOUS_BITCOIN_ADDRESS'))

    def test_handleEvent_bad_request_skips_only_that_address(self):
        with self.harness() as h:
            h.route(API + r'address=' + GENESIS, json={'reason': 'Invalid address'}, code=400)
            h.route(API, json=fixture_json(f'sfp_bitcoinabuse/reports_{ADDRESS}.json'))

            self.assertEqual([], h.run('BITCOIN_ADDRESS', GENESIS))
            self.assertFalse(h.module.errorState)
            self.assertEqual(['MALICIOUS_BITCOIN_ADDRESS', 'RAW_RIR_DATA'],
                             [e.eventType for e in h.run('BITCOIN_ADDRESS', ADDRESS)])

    def test_handleEvent_quota_and_server_errors_set_errorState(self):
        for code in (403, 429, 503):
            with self.subTest(code=code), self.harness() as h:
                h.route(API, json={'reason': 'nope'}, code=code)

                h.run('BITCOIN_ADDRESS', ADDRESS)
                h.run('BITCOIN_ADDRESS', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa')

                self.assertEqual([], h.emitted())
                self.assertTrue(h.module.errorState)
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_checks_each_address_once(self):
        with self.harness() as h:
            h.route(API, json=fixture_json(f'sfp_bitcoinabuse/reports_{ADDRESS}.json'))
            h.run('BITCOIN_ADDRESS', ADDRESS)
            h.run('BITCOIN_ADDRESS', ADDRESS)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_no_reports_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_bitcoinabuse/reports_empty.json'))

            self.assertEqual([], h.run('BITCOIN_ADDRESS', ADDRESS))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_reports_for_other_addresses_emit_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json(f'sfp_bitcoinabuse/reports_{ADDRESS}.json'))

            self.assertEqual([], h.run('BITCOIN_ADDRESS', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'))

    def test_handleEvent_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text='{"reports": [{"id": "5290')

            self.assertEqual([], h.run('BITCOIN_ADDRESS', ADDRESS))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_invalid_key_sets_errorState(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_bitcoinabuse/invalid_credentials.json'), code=401)

            h.run('BITCOIN_ADDRESS', ADDRESS)
            h.run('BITCOIN_ADDRESS', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa')

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_without_api_key_makes_no_request(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('BITCOIN_ADDRESS', ADDRESS))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_events(self):
        module = sfp_bitcoinabuse()
        self.assertEqual(['BITCOIN_ADDRESS', 'ETHEREUM_ADDRESS', 'TRON_ADDRESS', 'TON_ADDRESS', 'LITECOIN_ADDRESS'],
                         module.watchedEvents())
        self.assertEqual(['MALICIOUS_BITCOIN_ADDRESS', 'MALICIOUS_CRYPTOCURRENCY_ADDRESS', 'RAW_RIR_DATA'],
                         module.producedEvents())

    @staticmethod
    def reports_for(address, chain):
        """The reports fixture with the accused address replaced (the placeholder report stays)."""
        rec = copy.deepcopy(fixture_json(f'sfp_bitcoinabuse/reports_{ADDRESS}.json'))
        for report in rec['reports']:
            for addr in report['addresses']:
                if addr['address'] == ADDRESS:
                    addr.update(address=address, chain=chain)
        return rec

    def test_handleEvent_other_chains_are_malicious_cryptocurrency_addresses(self):
        for event_type, address, chain, reported in [
                ('TRON_ADDRESS', TRON, 'TRON', TRON),
                ('LITECOIN_ADDRESS', LITECOIN, 'LITECOIN', LITECOIN),
                # Ethereum addresses are case-insensitive
                ('ETHEREUM_ADDRESS', ETHEREUM, 'ETH', ETHEREUM.lower()),
                # a TON report may name the other user-friendly form of the same wallet
                ('TON_ADDRESS', TON, 'TON', TON_BOUNCEABLE)]:
            with self.subTest(chain=chain), self.harness() as h:
                h.route(API, json=self.reports_for(reported, chain))

                events = h.run(event_type, address)

                self.assertEqual(['MALICIOUS_CRYPTOCURRENCY_ADDRESS', 'RAW_RIR_DATA'], [e.eventType for e in events])
                self.assertEqual([
                    f"Chainabuse [{address}] 2 report(s): RUG_PULL, SEXTORTION\n"
                    f"<SFURL>https://chainabuse.com/address/{address}?chain={chain}</SFURL>"
                ], h.data('MALICIOUS_CRYPTOCURRENCY_ADDRESS'))
                self.assertEqual(f'https://api.chainabuse.com/v0/reports?address={address}&chain={chain}&perPage=50',
                                 h.urls()[0])
                self.assertEqual(event_type, events[0].sourceEvent.eventType)

    def test_handleEvent_reports_for_another_chain_address_do_not_count(self):
        with self.harness() as h:
            h.route(API, json=self.reports_for(TON_BOUNCEABLE, 'TON'))

            self.assertEqual([], h.run('TRON_ADDRESS', TRON))

    def test_handleEvent_raw_ton_target_and_every_form_is_checked_once(self):
        with self.harness() as h:
            h.route(API, json=self.reports_for(TON, 'TON'))

            events = h.run('TON_ADDRESS', TON_RAW)
            for form in (TON, TON_BOUNCEABLE, TON_RAW.upper()):
                self.assertEqual([], h.run('TON_ADDRESS', form))

            self.assertEqual(['MALICIOUS_CRYPTOCURRENCY_ADDRESS', 'RAW_RIR_DATA'], [e.eventType for e in events])
            self.assertEqual([f'https://api.chainabuse.com/v0/reports?address={TON_RAW.replace(":", "%3A")}'
                              '&chain=TON&perPage=50'], h.urls())

    def test_handleEvent_other_chains_can_be_turned_off(self):
        with ModuleHarness(sfp_bitcoinabuse, self.default_options,
                           opts=dict(self.default_options, api_key='ca_testkey', other_chains=False)) as h:
            h.route(API, json=fixture_json(f'sfp_bitcoinabuse/reports_{ADDRESS}.json'))

            for event_type, address in (('TRON_ADDRESS', TRON), ('ETHEREUM_ADDRESS', ETHEREUM),
                                        ('TON_ADDRESS', TON), ('LITECOIN_ADDRESS', LITECOIN)):
                self.assertEqual([], h.run(event_type, address))
            self.assertEqual([], h.requests)

            self.assertEqual(['MALICIOUS_BITCOIN_ADDRESS', 'RAW_RIR_DATA'],
                             [e.eventType for e in h.run('BITCOIN_ADDRESS', ADDRESS)])

    def test_handleEvent_strings_that_are_not_addresses_use_no_quota(self):
        with self.harness() as h:
            h.route(API, json=fixture_json(f'sfp_bitcoinabuse/reports_{ADDRESS}.json'))

            for event_type, data in (('BITCOIN_ADDRESS', 'notanaddress'), ('BITCOIN_ADDRESS', ADDRESS[:-1] + 'x'),
                                     ('TRON_ADDRESS', ADDRESS), ('ETHEREUM_ADDRESS', '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD'),
                                     ('TON_ADDRESS', TON[:-1] + 'A'), ('LITECOIN_ADDRESS', GENESIS),
                                     ('DOGECOIN_ADDRESS', 'DJwRnafcjDbzqWM5vsCphuyQuTc2QB3a8F')):
                with self.subTest(event_type=event_type, data=data):
                    self.assertEqual([], h.run(event_type, data))
            self.assertEqual([], h.requests)
            self.assertFalse(h.module.errorState)
