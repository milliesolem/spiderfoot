# Fixtures (test/unit/modules/fixtures/sfp_abuseipdb/), taken 2026-11-29:
#   blacklist_plaintext.txt  the plaintext blacklist example of https://docs.abuseipdb.com/#blacklist-endpoint,
#                            plus one IPv6 address written in long form (the list mixes v4 and v6)
#   error_unauthorized.json  real HTTP 401 body from api.abuseipdb.com/api/v2/blacklist with a bad key
#   error_rate_limited.json  the HTTP 429 body documented under "API Daily Rate Limits"
import unittest
from unittest import mock

from modules.sfp_abuseipdb import sfp_abuseipdb
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text

BLACKLIST = r'^https://api\.abuseipdb\.com/api/v2/blacklist\?'


class TestModuleAbuseipdb(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch('modules.sfp_abuseipdb.time.sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, target_value='spiderfoot.net', target_type='INTERNET_NAME', **opts):
        return ModuleHarness(sfp_abuseipdb, self.default_options, opts={**self.default_options, **opts},
                             target_value=target_value, target_type=target_type)

    def test_opts(self):
        module = sfp_abuseipdb()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_abuseipdb()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_abuseipdb()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_abuseipdb()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_abuseipdb()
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

    def test_no_api_key_makes_no_request(self):
        with self.harness(target_value='5.188.10.179', target_type='IP_ADDRESS') as h:
            self.assertEqual([], h.run('IP_ADDRESS', '5.188.10.179'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_blacklisted_ip_is_reported_as_malicious_and_blacklisted(self):
        with self.harness(target_value='5.188.10.179', target_type='IP_ADDRESS', api_key='k') as h:
            h.route(BLACKLIST, text=fixture_text('sfp_abuseipdb/blacklist_plaintext.txt'))
            events = h.run('IP_ADDRESS', '5.188.10.179')

            expected = "AbuseIPDB [5.188.10.179]\n<SFURL>https://www.abuseipdb.com/check/5.188.10.179</SFURL>"
            self.assertEqual(['MALICIOUS_IPADDR', 'BLACKLISTED_IPADDR'], [e.eventType for e in events])
            self.assertEqual([expected, expected], [e.data for e in events])
            req = h.requests[0]
            self.assertEqual('k', req['headers']['Key'])
            self.assertIn('plaintext=1', req['url'])
            self.assertIn('limit=10000', req['url'])
            # confidenceMinimum is a subscriber feature: not sent at the default of 100.
            self.assertNotIn('confidenceMinimum', req['url'])

    def test_blacklist_is_fetched_once_and_cached(self):
        with self.harness(api_key='k') as h:
            h.route(BLACKLIST, text=fixture_text('sfp_abuseipdb/blacklist_plaintext.txt'))
            h.run('IP_ADDRESS', '1.2.3.4')
            h.run('AFFILIATE_IPADDR', '95.70.0.46')
            self.assertEqual(1, len(h.requests))
            self.assertIn('abuseipdb', h.cache)
            self.assertEqual(['AbuseIPDB [95.70.0.46]\n<SFURL>https://www.abuseipdb.com/check/95.70.0.46</SFURL>'],
                             h.data('MALICIOUS_AFFILIATE_IPADDR'))
            self.assertEqual(1, len(h.data('BLACKLISTED_AFFILIATE_IPADDR')))
            self.assertEqual([], h.data('MALICIOUS_IPADDR'))

    def test_ipv6_matches_regardless_of_notation(self):
        with self.harness(api_key='k') as h:
            h.route(BLACKLIST, text=fixture_text('sfp_abuseipdb/blacklist_plaintext.txt'))
            h.run('IPV6_ADDRESS', '2001:db8::bad')
            self.assertEqual(['AbuseIPDB [2001:db8::bad]\n<SFURL>https://www.abuseipdb.com/check/2001:db8::bad</SFURL>'],
                             h.data('MALICIOUS_IPADDR'))

    def test_lower_confidence_minimum_is_sent(self):
        with self.harness(api_key='k', confidenceminimum=75) as h:
            h.route(BLACKLIST, text=fixture_text('sfp_abuseipdb/blacklist_plaintext.txt'))
            h.run('IP_ADDRESS', '1.2.3.4')
            self.assertIn('confidenceMinimum=75', h.requests[0]['url'])

    def test_ip_not_on_blacklist_emits_nothing(self):
        with self.harness(api_key='k') as h:
            h.route(BLACKLIST, text=fixture_text('sfp_abuseipdb/blacklist_plaintext.txt'))
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertFalse(h.module.errorState)

    def test_affiliates_skipped_when_disabled(self):
        with self.harness(api_key='k', checkaffiliates=False) as h:
            h.route(BLACKLIST, text=fixture_text('sfp_abuseipdb/blacklist_plaintext.txt'))
            self.assertEqual([], h.run('AFFILIATE_IPADDR', '95.70.0.46'))
            self.assertEqual([], h.requests)

    def test_rejected_key_sets_errorState_and_stops_querying(self):
        with self.harness(api_key='bad') as h:
            h.route(BLACKLIST, text=fixture_text('sfp_abuseipdb/error_unauthorized.json'), code=401)
            self.assertEqual([], h.run('IP_ADDRESS', '5.188.10.179'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '95.70.0.46'))
            self.assertEqual(1, len(h.requests))
            self.assertNotIn('abuseipdb', h.cache)

    def test_rate_limit_sets_errorState(self):
        with self.harness(api_key='k') as h:
            h.route(BLACKLIST, text=fixture_text('sfp_abuseipdb/error_rate_limited.json'), code=429)
            self.assertEqual([], h.run('IP_ADDRESS', '5.188.10.179'))
            self.assertTrue(h.module.errorState)

    def test_empty_body_sets_errorState(self):
        with self.harness(api_key='k') as h:
            h.route(BLACKLIST, text='')
            self.assertEqual([], h.run('IP_ADDRESS', '5.188.10.179'))
            self.assertTrue(h.module.errorState)

    def test_parseBlacklist_skips_comments_and_garbage(self):
        module = sfp_abuseipdb()
        module.setup(SpiderFoot(self.default_options), dict())
        ips = module.parseBlacklist("# generated\n1.2.3.4\nnot-an-ip\n\n2001:DB8::1\n")
        self.assertEqual({'1.2.3.4', '2001:db8::1'}, ips)
