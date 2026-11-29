# Fixtures (test/unit/modules/fixtures/sfp_xforce/). X-Force Exchange needs a key, none was available.
# The response bodies follow the OpenAPI spec served at https://api.xforce.ibmcloud.com/doc/swagger.yaml
# (read 2026-11-29):
#   ipr_malware_186.167.248.148.json  the documented example of GET /ipr/malware/{ip}
#   resolve_1.2.3.4.json              the documented example of GET /resolve/{input} (Passive.records)
#   ipr_history_186.167.248.148.json  GET /ipr/history/{ip} built from the documented 'ip' history schema
#                                     (created, reason, reasonDescription, geo, ip, cats, score)
#   not_authorized.json               real HTTP 401 body of https://api.xforce.ibmcloud.com/ipr/history/8.8.8.8
#                                     captured 2026-11-29
import unittest

from modules.sfp_xforce import sfp_xforce
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', 'it', '// ===END ICANN DOMAINS===']
API = r'^https://api\.xforce\.ibmcloud\.com/'
SFURL = '\n<SFURL>https://exchange.xforce.ibmcloud.com/ip/186.167.248.148</SFURL>'
HISTORY = 'Content found on multihoster ; 6.6 ; 2016-12-16T19:30:00.000Z ; Spam Malware' + SFURL
MALWARE = [
    'SPM ; Spam Zero-Day ; A1E89815F872CA691F942CFAABD872C4 ; cleverdoughcakes.com ; file://user8796750.zip ; '
    '2016-12-16T17:45:00Z ; 2016-12-16T17:45:00Z' + SFURL,
    'SPM ; Spam Zero-Day ; 5219CC74CABDBA8AB8D68A9B6FE74C25 ; empoweringtransitions.com ; file://user7697761.zip ; '
    '2016-12-16T11:30:00Z ; 2016-12-16T11:30:00Z' + SFURL,
]


class TestModuleXforce(unittest.TestCase):

    def test_opts(self):
        module = sfp_xforce()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_xforce()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_xforce()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_xforce()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "400", "404"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_xforce()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["401", "402", "403", "429"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_xforce()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_xforce()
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

    def harness(self, target='statestcorp.com', target_type='INTERNET_NAME', **opts):
        return ModuleHarness(sfp_xforce, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS,
                                   'xforce_api_key': 'key', 'xforce_api_key_password': 'pass',
                                   'age_limit_days': 0, **opts},
                             target_value=target, target_type=target_type)

    def route_ip(self, h, ip='186.167.248.148'):
        esc = ip.replace('.', r'\.')
        h.route(API + r'ipr/history/' + esc + '$', json=fixture_json('sfp_xforce/ipr_history_186.167.248.148.json'))
        h.route(API + r'ipr/malware/' + esc + '$', json=fixture_json('sfp_xforce/ipr_malware_186.167.248.148.json'))
        h.route(API + r'resolve/' + esc + '$', json=fixture_json('sfp_xforce/resolve_1.2.3.4.json'))

    def test_handleEvent_ip_reports_history_malware_and_passive_dns(self):
        with self.harness(verify=False) as h:
            self.route_ip(h)
            h.dns_answer('A', 'statestcorp.com', ['186.167.248.148'])

            h.run('IP_ADDRESS', '186.167.248.148')

            self.assertEqual([], h.unmatched)
            self.assertEqual('Basic a2V5OnBhc3M=', h.requests[0]['headers']['Authorization'])
            # The score 1 RIR record is not a finding.
            self.assertEqual([HISTORY] + MALWARE, h.data('MALICIOUS_IPADDR'))
            self.assertEqual([HISTORY] + MALWARE, h.data('BLACKLISTED_IPADDR'))
            self.assertEqual(['statestcorp.com'], h.data('INTERNET_NAME'))
            self.assertEqual(['statestcorp.com'], h.data('DOMAIN_NAME'))
            self.assertEqual(['www.gamato.it', 'horlickscreams.com'], h.data('CO_HOSTED_SITE'))
            self.assertEqual(3, len(h.data('RAW_RIR_DATA')))

    def test_handleEvent_ip_verify_keeps_only_hosts_still_resolving_there(self):
        with self.harness(verify=True) as h:
            self.route_ip(h)
            h.dns_answer('A', 'www.gamato.it', ['186.167.248.148'])
            h.dns_answer('A', 'horlickscreams.com', ['192.0.2.7'])

            h.run('IP_ADDRESS', '186.167.248.148')

            self.assertEqual(['www.gamato.it'], h.data('CO_HOSTED_SITE'))
            self.assertEqual([], h.data('INTERNET_NAME'))

    def test_handleEvent_ip_old_records_are_skipped(self):
        # Every fixture record dates from 2012-2017.
        with self.harness(verify=False, age_limit_days=30) as h:
            self.route_ip(h)

            h.run('IP_ADDRESS', '186.167.248.148')

            self.assertEqual({'RAW_RIR_DATA'}, h.types())

    def test_handleEvent_affiliate_uses_affiliate_types_and_skips_passive_dns(self):
        with self.harness() as h:
            self.route_ip(h)

            h.run('AFFILIATE_IPADDR', '186.167.248.148')

            self.assertEqual([HISTORY] + MALWARE, h.data('MALICIOUS_AFFILIATE_IPADDR'))
            self.assertEqual([HISTORY] + MALWARE, h.data('BLACKLISTED_AFFILIATE_IPADDR'))
            self.assertFalse(any('/resolve/' in u for u in h.urls()))

    def test_handleEvent_ipv6_subnet_is_looked_up(self):
        with self.harness(maxv6subnet=120) as h:
            h.route(API + r'ipr/history/', json=fixture_json('sfp_xforce/ipr_history_186.167.248.148.json'))
            h.route(API + r'ipr/malware/', text=fixture_text('sfp_xforce/not_found.json'), code=404)

            h.run('NETBLOCKV6_MEMBER', '2001:db8::/127')

            self.assertEqual(4, len(h.requests))
            self.assertEqual(2, len(h.data('MALICIOUS_SUBNET')))
            self.assertEqual(2, len(h.data('BLACKLISTED_SUBNET')))

    def test_handleEvent_ipv6_netblock_too_large_is_skipped(self):
        with self.harness(maxv6netblock=120) as h:
            h.run('NETBLOCKV6_OWNER', '2001:db8::/64')
            self.assertEqual([], h.requests)

    def test_handleEvent_not_found_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_xforce/not_found.json'), code=404)

            h.run('IP_ADDRESS', '192.0.2.1')

            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text='<html>', code=200)

            h.run('IP_ADDRESS', '186.167.248.148')

            self.assertEqual([], h.emitted())

    def test_handleEvent_rejected_key_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_xforce/not_authorized.json'), code=401)

            h.run('NETBLOCK_OWNER', '186.167.248.148/31')

            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.emitted())
