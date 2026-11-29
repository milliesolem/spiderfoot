# Fixtures (test/unit/modules/fixtures/sfp_pulsedive/), real replies of the Pulsedive API
# captured 2026-11-29 (keyless; the API serves keyless clients at 1 request/second):
#   indicator_8.8.8.8.json        https://pulsedive.com/api/indicator.php?indicator=8.8.8.8, trimmed to the
#                                 top-level fields plus threats, feeds and attributes (WHOIS properties dropped)
#   indicator_spiderfoot.net.json https://pulsedive.com/api/indicator.php?indicator=spiderfoot.net, same trim
#   not_found.json                HTTP 404 body for an unknown indicator
#   invalid_key.json              HTTP 401 body for key=invalidkey
#   rate_limit_second.json        HTTP 429 body when exceeding 1 request/second
import unittest
from unittest import mock

from modules.sfp_pulsedive import sfp_pulsedive
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://pulsedive\.com/api/indicator\.php\?indicator='

THREATS_8888 = [
    '8.8.8.8\n - CryptoMining (general)\n<SFURL>https://pulsedive.com/indicator/?iid=111601</SFURL>',
    '8.8.8.8\n - JS Crypto Miner (general)\n<SFURL>https://pulsedive.com/indicator/?iid=111601</SFURL>',
    '8.8.8.8\n - Monero (abuse)\n<SFURL>https://pulsedive.com/indicator/?iid=111601</SFURL>',
    '8.8.8.8\n - Phishing (general)\n<SFURL>https://pulsedive.com/indicator/?iid=111601</SFURL>',
    '8.8.8.8\n - SSH Brute Force (general)\n<SFURL>https://pulsedive.com/indicator/?iid=111601</SFURL>',
]


class TestModulePulsedive(unittest.TestCase):

    def test_opts(self):
        module = sfp_pulsedive()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_pulsedive()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_pulsedive()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_pulsedive()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_pulsedive()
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

    def setUp(self):
        patcher = mock.patch('modules.sfp_pulsedive.time.sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, target='8.8.8.8', target_type='IP_ADDRESS', **opts):
        return ModuleHarness(sfp_pulsedive, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', 'age_limit_days': 0, **opts},
                             target_value=target, target_type=target_type)

    def test_handleEvent_ip_emits_ports_and_threats(self):
        with self.harness() as h:
            h.route(API + r'8\.8\.8\.8&key=k$', json=fixture_json('sfp_pulsedive/indicator_8.8.8.8.json'))

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['8.8.8.8:443', '8.8.8.8:53', '8.8.8.8:80'], h.data('TCP_PORT_OPEN'))
            self.assertEqual(THREATS_8888, h.data('MALICIOUS_IPADDR'))
            self.assertEqual({'TCP_PORT_OPEN', 'MALICIOUS_IPADDR'}, h.types())

    def test_handleEvent_old_threats_are_skipped(self):
        # Every threat linked to 8.8.8.8 dates from 2018-2020.
        with self.harness(age_limit_days=30) as h:
            h.route(API, json=fixture_json('sfp_pulsedive/indicator_8.8.8.8.json'))

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual([], h.data('MALICIOUS_IPADDR'))
            self.assertEqual(3, len(h.data('TCP_PORT_OPEN')))

    def test_handleEvent_domain_without_threats_reports_ports_only(self):
        with self.harness(target='spiderfoot.net', target_type='INTERNET_NAME') as h:
            h.route(API + r'spiderfoot\.net&key=k$', json=fixture_json('sfp_pulsedive/indicator_spiderfoot.net.json'))

            h.run('INTERNET_NAME', 'spiderfoot.net')

            self.assertEqual(['spiderfoot.net:22', 'spiderfoot.net:443', 'spiderfoot.net:80'], h.data('TCP_PORT_OPEN'))
            self.assertEqual({'TCP_PORT_OPEN'}, h.types())

    def test_handleEvent_affiliate_threats_use_affiliate_type(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_pulsedive/indicator_8.8.8.8.json'))

            h.run('AFFILIATE_IPADDR', '8.8.8.8')

            self.assertEqual(THREATS_8888, h.data('MALICIOUS_AFFILIATE_IPADDR'))
            self.assertEqual([], h.data('MALICIOUS_IPADDR'))

    def test_handleEvent_netblock_queries_each_address(self):
        with self.harness(maxnetblock=24) as h:
            h.route(API + r'8\.8\.8\.8&', json=fixture_json('sfp_pulsedive/indicator_8.8.8.8.json'))
            h.route(API + r'8\.8\.8\.9&', text=fixture_text('sfp_pulsedive/not_found.json'), code=404)

            h.run('NETBLOCK_OWNER', '8.8.8.8/31')

            self.assertEqual(2, len(h.requests))
            self.assertEqual(THREATS_8888, h.data('MALICIOUS_IPADDR'))
            for e in h.emitted():
                self.assertEqual('8.8.8.8/31', e.sourceEvent.data)

    def test_handleEvent_netblock_stops_after_rejected_key(self):
        with self.harness(maxnetblock=24) as h:
            h.route(API, text=fixture_text('sfp_pulsedive/invalid_key.json'), code=401)

            h.run('NETBLOCK_OWNER', '8.8.8.8/30')

            self.assertTrue(h.module.errorState)
            # checkForStop() honours errorState: the rest of the block is not queried.
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.emitted())

    def test_handleEvent_netblock_too_large_is_skipped(self):
        with self.harness(maxnetblock=24) as h:
            h.run('NETBLOCK_OWNER', '8.8.0.0/16')
            self.assertEqual([], h.requests)

    def test_handleEvent_not_found_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_pulsedive/not_found.json'), code=404)

            h.run('IP_ADDRESS', '192.0.2.1')

            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)

    def test_handleEvent_error_body_and_malformed_json_emit_nothing(self):
        for resp in ({'text': fixture_text('sfp_pulsedive/not_found.json'), 'code': 200}, {'text': '<html>', 'code': 200}):
            with self.subTest(resp=resp):
                with self.harness() as h:
                    h.route(API, **resp)
                    h.run('IP_ADDRESS', '8.8.8.8')
                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)

    def test_handleEvent_rejected_key_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_pulsedive/invalid_key.json'), code=401)

            h.run('IP_ADDRESS', '8.8.8.8')
            h.run('IP_ADDRESS', '8.8.4.4')

            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.emitted())

    def test_handleEvent_per_second_rate_limit_is_retried_once(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_pulsedive/rate_limit_second.json'), code=429, times=1)
            h.route(API, json=fixture_json('sfp_pulsedive/indicator_8.8.8.8.json'))

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual(2, len(h.requests))
            self.assertFalse(h.module.errorState)
            self.assertEqual(THREATS_8888, h.data('MALICIOUS_IPADDR'))

    def test_handleEvent_exhausted_quota_sets_errorState(self):
        with self.harness() as h:
            h.route(API, json={'error': 'API rate limit exceeded: 10 requests per day.'}, code=429)

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
