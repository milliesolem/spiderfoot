# Fixtures (test/unit/modules/fixtures/sfp_alienvault/), captured from otx.alienvault.com on 2026-11-29
# (keyless; the endpoints answer the same shape with an OTX key) and trimmed to the fields the module reads:
#   general_185.220.101.1.json             /api/v1/indicators/IPv4/185.220.101.1/general (Tor exit, first 4 of 50 pulses)
#   general_8.8.8.8.json                   /api/v1/indicators/IPv4/8.8.8.8/general (whitelisted, no pulses)
#   url_list_hostname_spiderfoot.net.json  /api/v1/indicators/hostname/spiderfoot.net/url_list?page=1&limit=50
#   url_list_domain_spiderfoot.net.json    /api/v1/indicators/domain/spiderfoot.net/url_list?page=1 (has_next=true)
#   passive_dns_93.184.215.14.json         /api/v1/indicators/IPv4/93.184.215.14/passive_dns (first 4 records)
# The legacy /reputation section answered {"reputation": null} for every IP probed, including the Tor exit,
# so the module now reads pulse_info from /general instead.
import unittest
from datetime import datetime, timezone
from unittest import mock

from modules.sfp_alienvault import sfp_alienvault
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

API = r'^https://otx\.alienvault\.com/api/v1/indicators/'
TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', '// ===END ICANN DOMAINS===']
# The fixtures were captured on this day; pin the clock so the age limits stay meaningful.
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc).timestamp()


class TestModuleAlienvault(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch('modules.sfp_alienvault.time.time', return_value=NOW)
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, target_value='spiderfoot.net', target_type='INTERNET_NAME', **opts):
        return ModuleHarness(sfp_alienvault, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k', **opts},
                             target_value=target_value, target_type=target_type)

    def test_opts(self):
        module = sfp_alienvault()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_alienvault()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_alienvault()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_alienvault()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "404"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_alienvault()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        # TODO: http_codes = ["401", "402", "403", "429", "500", "502", "503"]
        http_codes = ["403", "429"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_alienvault()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_alienvault()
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
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('IP_ADDRESS', '185.220.101.1'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_ip_referenced_by_recent_pulses_is_malicious(self):
        with self.harness(target_value='185.220.101.1', target_type='IP_ADDRESS') as h:
            h.route(API + r'IPv4/185\.220\.101\.1/passive_dns$', json={'passive_dns': [], 'count': 0})
            h.route(API + r'IPv4/185\.220\.101\.1/general$', json=fixture_json('sfp_alienvault/general_185.220.101.1.json'))
            events = h.run('IP_ADDRESS', '185.220.101.1')

            self.assertEqual(['MALICIOUS_IPADDR'], [e.eventType for e in events])
            self.assertEqual(
                "AlienVault OTX [185.220.101.1]\n"
                " - Recent pulses: 4\n"
                " - CiscoASA → Attacker IPs – Australia – November 2026\n"
                " - Webscanners 2018-02-09  thru current day\n"
                " - Anonymization_Network | Nov 29, 2026 | Part 1/4\n"
                " - Anonymization_Network | Oct 30, 2026 | Part 1/4\n"
                "<SFURL>https://otx.alienvault.com/indicator/ip/185.220.101.1</SFURL>",
                events[0].data)
            self.assertEqual('IP_ADDRESS', events[0].sourceEvent.eventType)
            self.assertEqual('k', h.requests[0]['headers']['X-OTX-API-KEY'])
            self.assertEqual([], h.unmatched)

    def test_general_section_gets_a_long_timeout(self):
        # /general for a busy indicator (the Tor exit) took 10-35 s live on 2026-11-29,
        # beyond the 5 s default _fetchtimeout; other sections keep the default.
        with self.harness(target_value='185.220.101.1', target_type='IP_ADDRESS', _fetchtimeout=5) as h:
            h.route(API + r'IPv4/185\.220\.101\.1/passive_dns$', json={'passive_dns': [], 'count': 0})
            h.route(API + r'IPv4/185\.220\.101\.1/general$', json=fixture_json('sfp_alienvault/general_185.220.101.1.json'))
            h.run('IP_ADDRESS', '185.220.101.1')
            timeouts = {r['url'].rsplit('/', 1)[-1]: r['timeout'] for r in h.requests}
            self.assertEqual({'passive_dns': 5, 'general': 60}, timeouts)
        with self.harness(_fetchtimeout=90) as h:
            h.route(API, json={'pulse_info': {'count': 0, 'pulses': []}})
            h.run('AFFILIATE_IPADDR', '185.220.101.1')
            self.assertEqual(90, h.requests[0]['timeout'])

    def test_pulses_older_than_the_age_limit_are_ignored(self):
        data = fixture_json('sfp_alienvault/general_185.220.101.1.json')
        for pulse in data['pulse_info']['pulses'][1:]:
            pulse['modified'] = '2025-01-01T00:00:00.000000'
        with self.harness() as h:
            h.route(API + r'IPv4/185\.220\.101\.1/general$', json=data)
            # Only one pulse is recent, below the default min_pulses of 2.
            self.assertEqual([], h.run('AFFILIATE_IPADDR', '185.220.101.1'))
        with self.harness(min_pulses=1) as h:
            h.route(API + r'IPv4/185\.220\.101\.1/general$', json=data)
            events = h.run('AFFILIATE_IPADDR', '185.220.101.1')
            self.assertEqual(['MALICIOUS_AFFILIATE_IPADDR'], [e.eventType for e in events])
            self.assertIn(' - Recent pulses: 1\n - CiscoASA', events[0].data)

    def test_whitelisted_ip_is_not_reported(self):
        with self.harness(target_value='8.8.8.8', target_type='IP_ADDRESS', min_pulses=0) as h:
            h.route(API + r'IPv4/8\.8\.8\.8/passive_dns$', json={'passive_dns': [], 'count': 0})
            h.route(API + r'IPv4/8\.8\.8\.8/general$', json=fixture_json('sfp_alienvault/general_8.8.8.8.json'))
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertFalse(h.module.errorState)

    def test_netblock_member_ips_get_their_own_parent_events(self):
        with self.harness() as h:
            h.route(API + r'IPv4/185\.220\.101\.1/general$', json=fixture_json('sfp_alienvault/general_185.220.101.1.json'))
            h.route(API + r'IPv4/[0-9.]+/general$', json={'pulse_info': {'count': 0, 'pulses': []}})
            h.run('NETBLOCK_OWNER', '185.220.101.0/30')

            self.assertEqual(['IP_ADDRESS', 'MALICIOUS_IPADDR'], [e.eventType for e in h.events])
            ip_evt, mal_evt = h.events
            self.assertEqual('185.220.101.1', ip_evt.data)
            self.assertIs(ip_evt, mal_evt.sourceEvent)
            self.assertEqual(4, len(h.requests))

    def test_hostname_url_lists_become_linked_urls(self):
        with self.harness() as h:
            h.route(API + r'hostname/spiderfoot\.net/url_list\?page=1&', json=fixture_json('sfp_alienvault/url_list_hostname_spiderfoot.net.json'))
            h.route(API + r'domain/spiderfoot\.net/url_list\?page=1&', json=fixture_json('sfp_alienvault/url_list_domain_spiderfoot.net.json'))
            h.route(API + r'domain/spiderfoot\.net/url_list\?page=2&', json={'url_list': [], 'has_next': False})
            h.run('INTERNET_NAME', 'spiderfoot.net')

            self.assertEqual({'LINKED_URL_INTERNAL'}, h.types())
            self.assertEqual(sorted([
                'http://spiderfoot.net',
                'https://spiderfoot.net',
                'http://www.spiderfoot.net',
                'https://www.spiderfoot.net',
                'https://sf-edf258d.hx.spiderfoot.net/',
            ]), sorted(h.data('LINKED_URL_INTERNAL')))
            self.assertEqual(3, len(h.requests))
            self.assertEqual([], h.unmatched)

    def test_url_list_failure_does_not_crash(self):
        with self.harness() as h:
            h.route(API, text='', code=500)
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))

    def test_passive_dns_co_hosts(self):
        with self.harness(cohost_age_limit_days=90) as h:
            h.route(API + r'IPv4/93\.184\.215\.14/passive_dns$', json=fixture_json('sfp_alienvault/passive_dns_93.184.215.14.json'))
            h.route(API + r'IPv4/93\.184\.215\.14/general$', json={'pulse_info': {'count': 0, 'pulses': []}})
            for host in ['tracko.nl', 'slim01.jp', 'dango.ge', 'intraderu.co']:
                h.dns_answer('A', host, ['93.184.215.14'])
            h.run('IP_ADDRESS', '93.184.215.14')

            # tracko.nl (2026-08-22) and intraderu.co (2026-07-02) are older than 90 days.
            self.assertEqual(['slim01.jp', 'dango.ge'], h.data('CO_HOSTED_SITE'))
            self.assertEqual([], h.data('MALICIOUS_IPADDR'))

    def test_passive_dns_target_hosts_and_unresolved(self):
        data = {'passive_dns': [
            {'hostname': 'www.spiderfoot.net', 'last': '2026-11-20T00:00:00', 'address': '1.2.3.4'},
            {'hostname': 'www.spiderfoot.net', 'last': '2026-11-21T00:00:00', 'address': '1.2.3.4'},
            {'hostname': 'old.spiderfoot.net', 'last': '2026-11-21T00:00:00', 'address': '1.2.3.4'},
        ]}
        with self.harness() as h:
            h.route(API + r'IPv4/1\.2\.3\.4/passive_dns$', json=data)
            h.route(API + r'IPv4/1\.2\.3\.4/general$', json={'pulse_info': {'count': 0, 'pulses': []}})
            h.dns_answer('A', 'www.spiderfoot.net', ['1.2.3.4'])
            h.run('IP_ADDRESS', '1.2.3.4')
            self.assertEqual(['www.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual(['old.spiderfoot.net'], h.data('INTERNET_NAME_UNRESOLVED'))

    def test_invalid_key_sets_errorState(self):
        with self.harness() as h:
            h.route(API, json={'detail': 'Authentication required'}, code=403)
            self.assertEqual([], h.run('IP_ADDRESS', '185.220.101.1'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text='<html>oops</html>')
            self.assertEqual([], h.run('IP_ADDRESS', '185.220.101.1'))
            self.assertFalse(h.module.errorState)
