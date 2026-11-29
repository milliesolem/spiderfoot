# Fixtures (test/unit/modules/fixtures/sfp_phishstats/):
#   ip_95.85.244.113.json      real anonymous GET https://api.phishstats.info/api/phishing?_where=(ip,eq,95.85.244.113)
#                              &_sort=-id&_size=1, 2026-11-29 (a hosting IP from the phishstats.info "latest entries")
#   ip_8.8.8.8.json            real anonymous reply for 8.8.8.8, 2026-11-29 (a phishing host once resolved to it)
#   anonymous_daily_429.json   the anonymous daily quota reply documented at https://phishstats.info/api-docs
import json
import unittest

from modules.sfp_phishstats import sfp_phishstats
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://api\.phishstats\.info/api/phishing\?_where=%28ip%2Ceq%2C{}%29&_sort=-id&_size=1$'
HIT = '95.85.244.113'
HASH = '247c9a0b0d9fe55a8acfed8088f5536acdff7912aa03811da4b385b91fd89ca2'


class TestModulePhishstats(unittest.TestCase):

    def test_opts(self):
        module = sfp_phishstats()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_phishstats()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_phishstats()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_phishstats()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        h = ModuleHarness(sfp_phishstats, self.default_options, opts={**self.default_options, **opts},
                          target_value='spiderfoot.net', target_type='INTERNET_NAME')
        h.route(API.format(HIT.replace('.', r'\.')), text=fixture_text('sfp_phishstats/ip_95.85.244.113.json'))
        h.route(r'api\.phishstats\.info', text='[]')
        return h

    def test_handleEvent_listed_ip_without_key(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', HIT)

            text = f'PhishStats [{HIT}]\n<SFURL>https://phishstats.info/search/{HASH}</SFURL>'
            self.assertEqual(['RAW_RIR_DATA', 'BLACKLISTED_IPADDR', 'MALICIOUS_IPADDR'], [e.eventType for e in events])
            self.assertEqual([text], h.data('BLACKLISTED_IPADDR'))
            self.assertEqual([text], h.data('MALICIOUS_IPADDR'))
            self.assertEqual(fixture_json('sfp_phishstats/ip_95.85.244.113.json'), json.loads(events[0].data))
            self.assertTrue(all(e.sourceEvent.data == HIT for e in events))
            self.assertNotIn('X-API-Key', h.requests[0]['headers'])
            self.assertEqual('application/json', h.requests[0]['headers']['Accept'])
            self.assertEqual(15, h.requests[0]['timeout'])

    def test_handleEvent_sends_api_key_header(self):
        with self.harness(api_key='psk_test_key') as h:
            h.run('AFFILIATE_IPADDR', HIT)

            self.assertEqual('psk_test_key', h.requests[0]['headers']['X-API-Key'])
            self.assertEqual(1, len(h.data('MALICIOUS_AFFILIATE_IPADDR')))
            self.assertEqual(1, len(h.data('BLACKLISTED_AFFILIATE_IPADDR')))

    def test_handleEvent_no_record_emits_nothing(self):
        with self.harness() as h:
            self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_record_for_other_ip_is_skipped(self):
        with ModuleHarness(sfp_phishstats, self.default_options, opts=self.default_options) as h:
            h.route(r'api\.phishstats\.info', text=fixture_text('sfp_phishstats/ip_8.8.8.8.json'))

            self.assertEqual([], h.run('IP_ADDRESS', '8.8.4.4'))
            self.assertEqual(['RAW_RIR_DATA', 'BLACKLISTED_IPADDR', 'MALICIOUS_IPADDR'],
                             [e.eventType for e in h.run('IP_ADDRESS', '8.8.8.8')])

    def test_handleEvent_malformed_and_unexpected_replies_emit_nothing(self):
        for code, body in [(200, 'not json'), (200, '{"ip": "1.2.3.4"}'), (200, '[1]'), (200, None),
                           (500, 'error'), (404, '{"message": "no Route matched"}')]:
            with self.subTest(code=code, body=body), ModuleHarness(sfp_phishstats, self.default_options,
                                                                   opts=self.default_options) as h:
                h.route(r'api\.phishstats\.info', text=body, code=code)

                self.assertEqual([], h.run('IP_ADDRESS', HIT))
                self.assertFalse(h.module.errorState)

    def test_handleEvent_quota_and_auth_failures_set_errorState(self):
        for code, body in [(429, fixture_text('sfp_phishstats/anonymous_daily_429.json')),
                           (429, '{"message": "API rate limit exceeded (20/min)."}'),
                           (401, '{"error": "Invalid API key"}'), (403, '')]:
            with self.subTest(code=code, body=body), ModuleHarness(sfp_phishstats, self.default_options,
                                                                   opts=self.default_options) as h:
                h.route(r'api\.phishstats\.info', text=body, code=code)

                self.assertEqual([], h.run('IP_ADDRESS', HIT))
                self.assertTrue(h.module.errorState)
                self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_netblocks_are_off_by_default(self):
        with self.harness() as h:
            self.assertEqual([], h.run('NETBLOCK_OWNER', '95.85.244.112/30'))
            self.assertEqual([], h.run('NETBLOCK_MEMBER', '95.85.244.112/30'))
            self.assertEqual([], h.requests)

    def test_handleEvent_netblock_lookup_creates_ip_events(self):
        with self.harness(netblocklookup=True, maxnetblock=30) as h:
            events = h.run('NETBLOCK_OWNER', '95.85.244.112/30')

            self.assertEqual(4, len(h.requests))
            self.assertEqual(['IP_ADDRESS', 'RAW_RIR_DATA', 'BLACKLISTED_NETBLOCK', 'MALICIOUS_NETBLOCK'],
                             [e.eventType for e in events])
            self.assertEqual(HIT, events[0].data)
            self.assertEqual('95.85.244.112/30', events[0].sourceEvent.data)
            self.assertIs(events[0], events[3].sourceEvent)
            # IPs inside a checked netblock are not queried again
            self.assertEqual([], h.run('IP_ADDRESS', HIT))
            self.assertEqual(4, len(h.requests))

    def test_handleEvent_subnet_lookup_creates_affiliate_events(self):
        with self.harness(subnetlookup=True, maxsubnet=30) as h:
            h.run('NETBLOCK_MEMBER', '95.85.244.112/30')

            self.assertEqual([HIT], h.data('AFFILIATE_IPADDR'))
            self.assertEqual(1, len(h.data('MALICIOUS_SUBNET')))
            self.assertEqual(1, len(h.data('BLACKLISTED_SUBNET')))

    def test_handleEvent_netblock_larger_than_max_is_skipped(self):
        with self.harness(netblocklookup=True, maxnetblock=24) as h:
            self.assertEqual([], h.run('NETBLOCK_OWNER', '95.85.0.0/16'))
            self.assertEqual([], h.requests)

    def test_handleEvent_netblock_stops_at_quota(self):
        with ModuleHarness(sfp_phishstats, self.default_options,
                           opts={**self.default_options, 'netblocklookup': True, 'maxnetblock': 28}) as h:
            h.route(r'api\.phishstats\.info', text='[]', times=2)
            h.route(r'api\.phishstats\.info', text=fixture_text('sfp_phishstats/anonymous_daily_429.json'), code=429)

            self.assertEqual([], h.run('NETBLOCK_OWNER', '95.85.244.112/28'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(3, len(h.requests))
