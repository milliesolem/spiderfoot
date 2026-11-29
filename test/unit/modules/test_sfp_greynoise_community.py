# Fixtures (test/unit/modules/fixtures/sfp_greynoise_community/), taken 2026-11-29:
#   community_185.220.101.1.json          real keyless reply of api.greynoise.io/v3/community/185.220.101.1 (HTTP 200)
#   community_8.8.8.8_not_observed.json   real keyless reply for 8.8.8.8 (HTTP 404, "IP not observed")
#   community_1.1.1.1_riot.json           "Successful Lookup - RIOT IP" example of
#                                         https://docs.greynoise.io/docs/using-the-greynoise-community-api
#   community_rate_limited.json           the documented HTTP 429 body of the same page
import unittest
from datetime import datetime, timezone
from unittest import mock

from modules.sfp_greynoise_community import sfp_greynoise_community
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://api\.greynoise\.io/v3/community/'
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc).timestamp()


class TestModuleGreynoiseCommunity(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch('modules.sfp_greynoise_community.time.time', return_value=NOW)
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_greynoise_community, self.default_options,
                             opts={**self.default_options, **opts},
                             target_value='185.220.101.1', target_type='IP_ADDRESS')

    def test_opts(self):
        module = sfp_greynoise_community()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_greynoise_community()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_greynoise_community()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_greynoise_community()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_ignores_unwatched_events(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_greynoise_community()
        module.setup(sf, dict())
        module.setTarget(SpiderFootTarget('example target value', 'IP_ADDRESS'))
        evt = SpiderFootEvent('ROOT', 'example data', '', '')
        self.assertIsNone(module.handleEvent(evt))
        self.assertFalse(module.errorState)

    def test_malicious_noise_ip(self):
        with self.harness(api_key='k') as h:
            h.route(API + r'185\.220\.101\.1$', text=fixture_text('sfp_greynoise_community/community_185.220.101.1.json'))
            events = h.run('IP_ADDRESS', '185.220.101.1')

            self.assertEqual(['RAW_RIR_DATA', 'MALICIOUS_IPADDR'], [e.eventType for e in events])
            self.assertIn('"classification": "malicious"', events[0].data)
            self.assertEqual(
                "GreyNoise - Mass-Scanning IP Detected [185.220.101.1]\n"
                " - Classification: malicious\n"
                "<SFURL>https://viz.greynoise.io/ip/185.220.101.1</SFURL>",
                events[1].data)
            self.assertEqual('k', h.requests[0]['headers']['key'])

    def test_works_without_an_api_key(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_greynoise_community/community_185.220.101.1.json'))
            events = h.run('AFFILIATE_IPADDR', '185.220.101.1')
            self.assertEqual(['RAW_RIR_DATA', 'MALICIOUS_AFFILIATE_IPADDR'], [e.eventType for e in events])
            self.assertNotIn('key', h.requests[0]['headers'])
            self.assertFalse(h.module.errorState)

    def test_not_observed_404_is_not_an_error(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_greynoise_community/community_8.8.8.8_not_observed.json'), code=404)
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertFalse(h.module.errorState)
            h.run('IP_ADDRESS', '8.8.4.4')
            self.assertEqual(2, len(h.requests))

    def test_riot_ip_is_not_malicious(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_greynoise_community/community_1.1.1.1_riot.json'))
            self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))

    def test_benign_noise_ip_reports_company_but_not_malicious(self):
        data = fixture_json('sfp_greynoise_community/community_185.220.101.1.json')
        data.update({'classification': 'benign', 'name': 'Shodan.io'})
        with self.harness() as h:
            h.route(API, json=data)
            h.run('IP_ADDRESS', '185.220.101.1')
            self.assertEqual(['RAW_RIR_DATA', 'COMPANY_NAME'], [e.eventType for e in h.events])
            self.assertEqual(['Shodan.io'], h.data('COMPANY_NAME'))

    def test_old_record_is_skipped(self):
        data = fixture_json('sfp_greynoise_community/community_185.220.101.1.json')
        data['last_seen'] = '2026-09-01'
        with self.harness() as h:
            h.route(API, json=data)
            self.assertEqual([], h.run('IP_ADDRESS', '185.220.101.1'))
        with self.harness(age_limit_days=0) as h:
            h.route(API, json=data)
            self.assertEqual(['RAW_RIR_DATA', 'MALICIOUS_IPADDR'], [e.eventType for e in h.run('IP_ADDRESS', '185.220.101.1')])

    def test_rate_limit_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_greynoise_community/community_rate_limited.json'), code=429)
            self.assertEqual([], h.run('IP_ADDRESS', '185.220.101.1'))
            self.assertTrue(h.module.errorState)
            h.run('IP_ADDRESS', '185.220.101.2')
            self.assertEqual(1, len(h.requests))

    def test_bad_key_sets_errorState(self):
        with self.harness(api_key='bad') as h:
            h.route(API, json={'message': 'Authentication Error has Occurred, check your API Key'}, code=401)
            h.run('IP_ADDRESS', '185.220.101.1')
            self.assertTrue(h.module.errorState)

    def test_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text='not json')
            self.assertEqual([], h.run('IP_ADDRESS', '185.220.101.1'))
            self.assertFalse(h.module.errorState)
