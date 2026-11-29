# Fixtures (test/unit/modules/fixtures/sfp_maltiverse/), captured keyless from api.maltiverse.com on 2026-11-29
# (anonymous callers get 20 lookups a day), with the blacklist arrays trimmed:
#   ip_185.220.101.1.json          /ip/185.220.101.1, classification malicious (3 recent + 2 old sightings)
#   ip_8.8.8.8_whitelist.json      /ip/8.8.8.8, classification whitelist but with recent blacklist sightings
#   ip_44.31.255.254_neutral.json  /ip/44.31.255.254, classification neutral, no blacklist
#   error_not_public.json          HTTP 400 body for /ip/192.0.2.1
#   error_invalid_token.json       HTTP 401 body for "Authorization: Bearer invalid"
import unittest
from datetime import datetime, timezone
from unittest import mock

from modules.sfp_maltiverse import sfp_maltiverse
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://api\.maltiverse\.com/ip/'
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc).timestamp()


class TestModuleMaltiverse(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch('modules.sfp_maltiverse.time.time', return_value=NOW)
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_maltiverse, self.default_options,
                             opts={**self.default_options, **opts},
                             target_value='185.220.101.1', target_type='IP_ADDRESS')

    def test_opts(self):
        module = sfp_maltiverse()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_maltiverse()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_maltiverse()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_maltiverse()
        self.assertIsInstance(module.producedEvents(), list)

    def test_malicious_ip_with_recent_sightings(self):
        with self.harness() as h:
            h.route(API + r'185\.220\.101\.1$', text=fixture_text('sfp_maltiverse/ip_185.220.101.1.json'))
            events = h.run('IP_ADDRESS', '185.220.101.1')

            self.assertEqual(['RAW_RIR_DATA', 'MALICIOUS_IPADDR'], [e.eventType for e in events])
            self.assertEqual(
                "Maltiverse [185.220.101.1]\n"
                " - DESCRIPTION : ET TOR Known Tor Relay/Router (Not Exit) Node TCP Traffic\n"
                " - DESCRIPTION : ET TOR Known Tor Exit Node TCP Traffic\n"
                " - DESCRIPTION : HTTP Spammer\n",
                events[1].data)
            self.assertIn('"classification": "malicious"', events[0].data)
            # Keyless by default.
            self.assertNotIn('Authorization', h.requests[0]['headers'])

    def test_api_key_is_sent_as_bearer_token(self):
        with self.harness(api_key='jwt') as h:
            h.route(API, text=fixture_text('sfp_maltiverse/ip_185.220.101.1.json'))
            h.run('AFFILIATE_IPADDR', '185.220.101.1')
            self.assertEqual('Bearer jwt', h.requests[0]['headers']['Authorization'])
            self.assertEqual(['MALICIOUS_AFFILIATE_IPADDR'], [e.eventType for e in h.events if e.eventType.startswith('MALICIOUS')])

    def test_age_limit_zero_includes_old_sightings(self):
        with self.harness(age_limit_days=0) as h:
            h.route(API, text=fixture_text('sfp_maltiverse/ip_185.220.101.1.json'))
            h.run('IP_ADDRESS', '185.220.101.1')
            self.assertIn(' - DESCRIPTION : SSH Attacker\n', h.data('MALICIOUS_IPADDR')[0])
            self.assertEqual(1, h.data('MALICIOUS_IPADDR')[0].count('SSH Attacker'))

    def test_only_old_sightings_emit_nothing(self):
        data = fixture_json('sfp_maltiverse/ip_185.220.101.1.json')
        data['blacklist'] = data['blacklist'][3:]
        with self.harness() as h:
            h.route(API, json=data)
            self.assertEqual([], h.run('IP_ADDRESS', '185.220.101.1'))

    def test_whitelisted_ip_is_not_malicious(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_maltiverse/ip_8.8.8.8_whitelist.json'))
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))

    def test_neutral_ip_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_maltiverse/ip_44.31.255.254_neutral.json'))
            self.assertEqual([], h.run('IP_ADDRESS', '44.31.255.254'))
            self.assertFalse(h.module.errorState)

    def test_netblock_keeps_going_after_non_public_ip(self):
        with self.harness() as h:
            h.route(API + r'185\.220\.101\.0$', text=fixture_text('sfp_maltiverse/error_not_public.json'), code=400)
            h.route(API + r'185\.220\.101\.1$', text=fixture_text('sfp_maltiverse/ip_185.220.101.1.json'))
            h.route(API, text=fixture_text('sfp_maltiverse/ip_44.31.255.254_neutral.json'))
            h.run('NETBLOCK_OWNER', '185.220.101.0/30')

            self.assertEqual(4, len(h.requests))
            self.assertEqual(['IP_ADDRESS', 'RAW_RIR_DATA', 'MALICIOUS_IPADDR'], [e.eventType for e in h.events])
            ip_evt = h.events[0]
            self.assertEqual('185.220.101.1', ip_evt.data)
            self.assertIs(ip_evt, h.events[2].sourceEvent)

    def test_netblock_member_reports_affiliates(self):
        with self.harness(subnetlookup=True) as h:
            h.route(API + r'185\.220\.101\.1$', text=fixture_text('sfp_maltiverse/ip_185.220.101.1.json'))
            h.route(API, text=fixture_text('sfp_maltiverse/ip_44.31.255.254_neutral.json'))
            h.run('NETBLOCK_MEMBER', '185.220.101.0/30')
            self.assertEqual(['AFFILIATE_IPADDR', 'RAW_RIR_DATA', 'MALICIOUS_AFFILIATE_IPADDR'], [e.eventType for e in h.events])

    def test_affiliates_skipped_when_disabled(self):
        with self.harness(checkaffiliates=False) as h:
            self.assertEqual([], h.run('AFFILIATE_IPADDR', '185.220.101.1'))
            self.assertEqual([], h.requests)

    def test_rate_limit_sets_errorState(self):
        with self.harness() as h:
            h.route(API, json={'message': 'Too many requests', 'status': 'fail'}, code=429)
            h.run('NETBLOCK_OWNER', '185.220.101.0/30')
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_invalid_token_sets_errorState(self):
        with self.harness(api_key='bad') as h:
            h.route(API, text=fixture_text('sfp_maltiverse/error_invalid_token.json'), code=401)
            self.assertEqual([], h.run('IP_ADDRESS', '185.220.101.1'))
            self.assertTrue(h.module.errorState)

    def test_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text='<html>error</html>')
            self.assertEqual([], h.run('IP_ADDRESS', '185.220.101.1'))
