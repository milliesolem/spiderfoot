# Fixtures (test/unit/modules/fixtures/sfp_tonapi/), from https://tonapi.io/v2 on 2026-12-01:
#   account_tether_treasury.json      accounts/0:23fa97..., tether-treasury.ton, the largest holder of Tether's
#                                     USDT jetton on TON (jettons/<USDT master>/holders)
#   jetton_usdt_tether_treasury.json  accounts/0:23fa97.../jettons/EQCxE6mU... (USDT); the jetton's image URL removed
#   backresolve_tether_treasury.json  accounts/0:23fa97.../dns/backresolve
#   account_notcoin.json              accounts/0:b8f428..., the wallet that owns the @notcoin username NFT
#                                     (dns/notcoin.t.me)
#   nfts_notcoin.json                 accounts/0:b8f428.../nfts?collection=EQCA14o1...(Telegram Usernames), trimmed:
#                                     previews, buttons and hashes removed
#   jetton_none.json                  the HTTP 404 body of accounts/0:b8f428.../jettons/EQCxE6mU..., a wallet
#                                     without USDT
#   nfts_empty.json, backresolve_empty.json  the answers for a wallet without usernames or DNS names
#   account_nonexist.json             accounts/<an address that never received anything>
#   invalid_address.json              the HTTP 400 body of accounts/notanaddress
#   invalid_key.json                  the HTTP 401 body for a malformed Bearer token
import unittest
from unittest.mock import call, patch

from modules.sfp_tonapi import sfp_tonapi
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

# tether-treasury.ton, 0:23fa979918f1fe702db9100bf843e87c7015eccd39a4721e9b6bac170bc04ce3
TETHER_RAW = '0:23fa979918f1fe702db9100bf843e87c7015eccd39a4721e9b6bac170bc04ce3'
TETHER = 'UQAj-peZGPH-cC25EAv4Q-h8cBXszTmkch6ba6wXC8BM40qt'
TETHER_BOUNCEABLE = 'EQAj-peZGPH-cC25EAv4Q-h8cBXszTmkch6ba6wXC8BM4xdo'
# 0:b8f428e7cfcbde94657160fee530d0e5cc33ba57fbf3729aa59fab2a5eb535ff
NOTCOIN = 'EQC49Cjnz8velGVxYP7lMNDlzDO6V_vzcpqln6sqXrU1_zqx'
UNUSED = 'UQDwJycM4dArzq_2wgPJGalFdDlES7AfMC0fQhFxH3WPwx35'
USDT = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs'
USERNAMES = 'EQCA14o1-VWhS2efqoh_9M1b_A9DtKTuoqfmkn83AbJzwnPi'
API = r'^https://tonapi\.io/v2/accounts/'


class TestModuleTonapi(unittest.TestCase):

    def test_opts(self):
        module = sfp_tonapi()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tonapi()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tonapi()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tonapi()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_tonapi, self.default_options,
                             opts=dict(self.default_options, **dict(dict(api_key='', pause=0), **opts)))

    def route_wallet(self, h, address, account, jetton=None, nfts='nfts_empty.json', backresolve='backresolve_empty.json'):
        h.route(API + address + r'$', json=fixture_json(f'sfp_tonapi/{account}'))
        if jetton:
            h.route(API + address + '/jettons/' + USDT + '$', json=fixture_json(f'sfp_tonapi/{jetton}'))
        else:
            h.route(API + address + '/jettons/', json=fixture_json('sfp_tonapi/jetton_none.json'), code=404)
        h.route(API + address + r'/nfts\?', json=fixture_json(f'sfp_tonapi/{nfts}'))
        h.route(API + address + '/dns/backresolve$', json=fixture_json(f'sfp_tonapi/{backresolve}'))

    def route_tether(self, h, address=TETHER):
        self.route_wallet(h, address, 'account_tether_treasury.json', jetton='jetton_usdt_tether_treasury.json',
                          backresolve='backresolve_tether_treasury.json')

    def test_handleEvent_reports_balances_and_dns_names(self):
        with self.harness() as h:
            self.route_tether(h)

            events = h.run('TON_ADDRESS', TETHER)

            self.assertEqual(['TON_BALANCE', 'TON_BALANCE', 'DESCRIPTION_ABSTRACT'], [e.eventType for e in events])
            self.assertEqual(['6.682421512 TON', '929188090.649245 USDT'], h.data('TON_BALANCE'))
            # the account's name is its own .ton name, so it is reported once
            self.assertEqual(['TON DNS names: tether-treasury.ton'], h.data('DESCRIPTION_ABSTRACT'))
            self.assertTrue(all(e.sourceEvent.eventType == 'TON_ADDRESS' for e in events))
            self.assertEqual([
                f'https://tonapi.io/v2/accounts/{TETHER}',
                f'https://tonapi.io/v2/accounts/{TETHER}/jettons/{USDT}',
                f'https://tonapi.io/v2/accounts/{TETHER}/nfts?collection={USERNAMES}&limit=25',
                f'https://tonapi.io/v2/accounts/{TETHER}/dns/backresolve',
            ], h.urls())
            self.assertTrue(all('Authorization' not in r['headers'] for r in h.requests))
            self.assertEqual([], h.unmatched)

    def test_handleEvent_reports_owned_telegram_usernames(self):
        with self.harness() as h:
            self.route_wallet(h, NOTCOIN, 'account_notcoin.json', nfts='nfts_notcoin.json')

            events = h.run('TON_ADDRESS', NOTCOIN)

            self.assertEqual(['TON_BALANCE', 'SOCIAL_MEDIA', 'SOCIAL_MEDIA', 'SOCIAL_MEDIA'],
                             [e.eventType for e in events])
            self.assertEqual(['6.136849872 TON'], h.data('TON_BALANCE'))
            # the form sfp_telegram reads
            self.assertEqual(['Telegram: <SFURL>https://t.me/stckr</SFURL>',
                              'Telegram: <SFURL>https://t.me/notcoin</SFURL>',
                              'Telegram: <SFURL>https://t.me/sticker_bot</SFURL>'], h.data('SOCIAL_MEDIA'))

    def test_handleEvent_takes_usernames_from_dns_names_once(self):
        with self.harness() as h:
            # routes are tried in the order they were added
            h.route(API + NOTCOIN + '/dns/backresolve$',
                    json={'domains': ['notcoin.t.me', 'durov.t.me', 'not-coin.ton', 'x.t.me', 'BAD.t.me', 7]})
            self.route_wallet(h, NOTCOIN, 'account_notcoin.json', nfts='nfts_notcoin.json')

            h.run('TON_ADDRESS', NOTCOIN)

            self.assertEqual(['https://t.me/stckr', 'https://t.me/notcoin', 'https://t.me/sticker_bot',
                              'https://t.me/durov'],
                             [d.split('<SFURL>')[1].split('</SFURL>')[0] for d in h.data('SOCIAL_MEDIA')])
            self.assertEqual(['TON DNS names: not-coin.ton'], h.data('DESCRIPTION_ABSTRACT'))

    def test_handleEvent_caps_usernames(self):
        with self.harness(max_usernames=2) as h:
            self.route_wallet(h, NOTCOIN, 'account_notcoin.json', nfts='nfts_notcoin.json')

            h.run('TON_ADDRESS', NOTCOIN)

            self.assertEqual(2, len(h.data('SOCIAL_MEDIA')))
            self.assertIn(f'https://tonapi.io/v2/accounts/{NOTCOIN}/nfts?collection={USERNAMES}&limit=2', h.urls())

    def test_handleEvent_ignores_nfts_it_does_not_own_and_other_collections(self):
        nfts = fixture_json('sfp_tonapi/nfts_notcoin.json')
        stckr, notcoin, sticker_bot = nfts['nft_items']
        nfts['nft_items'] = [
            dict(stckr, owner=dict(stckr['owner'], address=TETHER_RAW)),  # on sale or owned by another wallet
            dict(notcoin, collection=dict(notcoin['collection'], address=TETHER_RAW)),  # a look-alike collection
            dict(sticker_bot, dns='sticker_bot.t.me.evil'),
            dict(sticker_bot, dns=None),
            dict(sticker_bot, owner='x'),
            'x',
        ]
        with self.harness() as h:
            h.route(API + NOTCOIN + r'/nfts\?', json=nfts)
            self.route_wallet(h, NOTCOIN, 'account_notcoin.json')

            h.run('TON_ADDRESS', NOTCOIN)

            self.assertEqual([], h.data('SOCIAL_MEDIA'))

    def test_handleEvent_without_username_lookups_reports_the_name(self):
        with self.harness(usernames=False) as h:
            self.route_tether(h)

            h.run('TON_ADDRESS', TETHER)

            self.assertEqual(['TON account name: tether-treasury.ton'], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_known_account_label(self):
        account = dict(fixture_json('sfp_tonapi/account_notcoin.json'), name='Notcoin team')
        with self.harness() as h:
            h.route(API + NOTCOIN + '$', json=account)
            self.route_wallet(h, NOTCOIN, 'account_notcoin.json')

            h.run('TON_ADDRESS', NOTCOIN)

            self.assertEqual(['TON account name: Notcoin team'], h.data('DESCRIPTION_ABSTRACT'))

    def test_handleEvent_scam_flag_is_malicious(self):
        account = dict(fixture_json('sfp_tonapi/account_notcoin.json'), is_scam=True)
        with self.harness() as h:
            h.route(API + NOTCOIN + '$', json=account)
            self.route_wallet(h, NOTCOIN, 'account_notcoin.json')

            h.run('TON_ADDRESS', NOTCOIN)

            self.assertEqual([f"Tonapi [{NOTCOIN}] marked as a scam by Tonkeeper\n"
                              f"<SFURL>https://tonviewer.com/{NOTCOIN}</SFURL>"],
                             h.data('MALICIOUS_CRYPTOCURRENCY_ADDRESS'))

    def test_handleEvent_every_form_of_an_address_is_checked_once(self):
        with self.harness() as h:
            self.route_tether(h)
            self.route_tether(h, TETHER_RAW)

            h.run('TON_ADDRESS', TETHER_RAW)
            for form in (TETHER, TETHER_BOUNCEABLE, TETHER_RAW.upper()):
                self.assertEqual([], h.run('TON_ADDRESS', form))

            self.assertEqual(4, len(h.requests))
            self.assertEqual(f'https://tonapi.io/v2/accounts/{TETHER_RAW}', h.urls()[0])
            self.assertEqual(['6.682421512 TON', '929188090.649245 USDT'], h.data('TON_BALANCE'))

    def test_handleEvent_standard_base64_is_sent_as_base64url(self):
        with self.harness() as h:
            self.route_tether(h)

            h.run('TON_ADDRESS', TETHER.replace('-', '+').replace('_', '/'))

            self.assertEqual(f'https://tonapi.io/v2/accounts/{TETHER}', h.urls()[0])

    def test_handleEvent_sends_the_api_key_as_bearer_token(self):
        with self.harness(api_key='AE5XKEY') as h:
            self.route_tether(h)

            h.run('TON_ADDRESS', TETHER)

            self.assertTrue(all(r['headers']['Authorization'] == 'Bearer AE5XKEY' for r in h.requests))
            self.assertFalse([u for u in h.urls() if 'AE5XKEY' in u])

    def test_handleEvent_account_that_never_received_anything(self):
        with self.harness() as h:
            h.route(API + UNUSED + '$', json=fixture_json('sfp_tonapi/account_nonexist.json'))

            self.assertEqual([], h.run('TON_ADDRESS', UNUSED))
            self.assertEqual(1, len(h.requests))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_skips_invalid_addresses(self):
        with self.harness() as h:
            for data in ('notanaddress', TETHER[:-1] + 'A', '1:' + 'ab' * 32, 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'):
                self.assertEqual([], h.run('TON_ADDRESS', data))
            self.assertEqual([], h.requests)

    def test_handleEvent_answer_for_another_account_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_tonapi/account_notcoin.json'))

            self.assertEqual([], h.run('TON_ADDRESS', TETHER))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_bad_request_skips_only_that_address(self):
        with self.harness() as h:
            h.route(API + UNUSED, json=fixture_json('sfp_tonapi/invalid_address.json'), code=400)
            self.route_tether(h)

            self.assertEqual([], h.run('TON_ADDRESS', UNUSED))
            self.assertFalse(h.module.errorState)
            self.assertTrue(h.run('TON_ADDRESS', TETHER))

    def test_handleEvent_invalid_key_sets_errorState(self):
        with self.harness(api_key='bad') as h:
            h.route(API, json=fixture_json('sfp_tonapi/invalid_key.json'), code=401)

            h.run('TON_ADDRESS', TETHER)
            h.run('TON_ADDRESS', NOTCOIN)

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_rate_limit_is_retried_once(self):
        with self.harness() as h, patch('modules.sfp_tonapi.time.sleep') as sleep:
            h.route(API, json={'error': 'rate limit: 1 requests per 1s'}, code=429, times=1)
            self.route_tether(h)

            h.run('TON_ADDRESS', TETHER)

            self.assertEqual(['6.682421512 TON', '929188090.649245 USDT'], h.data('TON_BALANCE'))
            self.assertFalse(h.module.errorState)
            self.assertEqual(5, len(h.requests))
            self.assertIn(call(4), sleep.call_args_list)

    def test_handleEvent_rate_limit_twice_sets_errorState(self):
        with self.harness() as h, patch('modules.sfp_tonapi.time.sleep'):
            h.route(API + TETHER + '/jettons/', json={'error': 'rate limit'}, code=429)
            self.route_tether(h)

            h.run('TON_ADDRESS', TETHER)
            h.run('TON_ADDRESS', NOTCOIN)

            # the balance came first; nothing after the second refusal
            self.assertEqual(['6.682421512 TON'], h.data('TON_BALANCE'))
            self.assertEqual([], h.data('DESCRIPTION_ABSTRACT'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(3, len(h.requests))

    def test_handleEvent_server_error_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text='<html>502 Bad Gateway</html>', code=502)

            self.assertEqual([], h.run('TON_ADDRESS', TETHER))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_malformed_or_unexpected_responses_emit_nothing(self):
        account = fixture_json('sfp_tonapi/account_tether_treasury.json')
        cases = [
            dict(text='{"address":"0:23fa9799'),
            dict(text=''),
            dict(json=[account]),
            dict(json=dict(account, balance='6682421512')),
            dict(json=dict(account, balance=-1)),
            dict(json=dict(account, balance=None)),
            dict(json={k: v for k, v in account.items() if k != 'address'}),
        ]
        for case in cases:
            with self.subTest(case=case), self.harness() as h:
                h.route(API + TETHER + '$', **case)
                self.assertEqual([], h.run('TON_ADDRESS', TETHER))
                self.assertFalse(h.module.errorState)

    def test_handleEvent_unexpected_jetton_answers_are_ignored(self):
        jetton = fixture_json('sfp_tonapi/jetton_usdt_tether_treasury.json')
        for answer in (dict(jetton, balance=5), dict(jetton, balance='-5'), dict(jetton, balance='0'),
                       dict(jetton, jetton=dict(jetton['jetton'], address=TETHER_RAW)), dict(jetton, jetton=None)):
            with self.subTest(answer=answer), self.harness() as h:
                h.route(API + TETHER + '/jettons/', json=answer)
                self.route_tether(h)

                h.run('TON_ADDRESS', TETHER)

                self.assertEqual(['6.682421512 TON'], h.data('TON_BALANCE'))

    def test_isTonDomain(self):
        for name in ('foundation.ton', 'tether-treasury.ton', 'wallet.foundation.ton', '1.ton'):
            with self.subTest(name=name):
                self.assertTrue(sfp_tonapi.isTonDomain(name))
        for name in ('ton', '.ton', 'a..ton', 'Foundation.ton', 'foundation.t.me', 'foundation.ton.', 'a b.ton',
                     'foundation.com'):
            with self.subTest(name=name):
                self.assertFalse(sfp_tonapi.isTonDomain(name))

    def test_handleEvent_no_username_lookups_when_none_are_wanted(self):
        with self.harness(max_usernames=0) as h:
            self.route_wallet(h, NOTCOIN, 'account_notcoin.json', nfts='nfts_notcoin.json')

            h.run('TON_ADDRESS', NOTCOIN)

            self.assertEqual([], h.data('SOCIAL_MEDIA'))
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_stops_after_a_refused_nft_query(self):
        with self.harness() as h, patch('modules.sfp_tonapi.time.sleep'):
            h.route(API + NOTCOIN + r'/nfts\?', json={'error': 'rate limit'}, code=429)
            self.route_wallet(h, NOTCOIN, 'account_notcoin.json', nfts='nfts_notcoin.json')

            h.run('TON_ADDRESS', NOTCOIN)

            self.assertEqual(['6.136849872 TON'], h.data('TON_BALANCE'))
            self.assertTrue(h.module.errorState)
            self.assertFalse([u for u in h.urls() if 'backresolve' in u])
