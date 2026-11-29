# Fixtures (test/unit/modules/fixtures/sfp_virustotal/). VirusTotal needs a key, none was available:
#   ip_*.json, domain_*.json  API v3 objects in the shape documented at
#                             https://docs.virustotal.com/reference/ip-object and
#                             https://docs.virustotal.com/reference/domains-object (read 2026-11-29):
#                             data.{id,type,links,attributes.last_analysis_stats} plus, when requested with
#                             ?relationships=subdomains,siblings, data.relationships.<name>.data[] descriptors
#                             (https://docs.virustotal.com/reference/relationships). 31.139.65.245 is the
#                             address used in VirusTotal's own IP object example.
#   wrong_credentials.json    real HTTP 401 body of https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8
#                             with "x-apikey: invalid", captured 2026-11-29
#   not_found.json, quota_exceeded.json  error bodies (NotFoundError 404, QuotaExceededError 429) in the same
#                             {"error": {code, message}} envelope
import unittest
from unittest import mock

from modules.sfp_virustotal import sfp_virustotal
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', '// ===END ICANN DOMAINS===']
API = r'^https://www\.virustotal\.com/api/v3/'


class TestModuleVirustotal(unittest.TestCase):

    def test_opts(self):
        module = sfp_virustotal()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_virustotal()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_virustotal()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_virustotal()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_virustotal()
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
        patcher = mock.patch('modules.sfp_virustotal.time.sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, target='spiderfoot.net', target_type='INTERNET_NAME', **opts):
        return ModuleHarness(sfp_virustotal, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k', **opts},
                             target_value=target, target_type=target_type)

    def test_handleEvent_malicious_ip(self):
        with self.harness(target='31.139.65.245', target_type='IP_ADDRESS') as h:
            h.route(API + r'ip_addresses/31\.139\.65\.245$', json=fixture_json('sfp_virustotal/ip_31.139.65.245_malicious.json'))

            h.run('IP_ADDRESS', '31.139.65.245')

            self.assertEqual([], h.unmatched)
            self.assertEqual('k', h.requests[0]['headers']['x-apikey'])
            self.assertEqual(['VirusTotal [31.139.65.245]\n<SFURL>https://www.virustotal.com/gui/ip-address/31.139.65.245</SFURL>'],
                             h.data('MALICIOUS_IPADDR'))
            self.assertEqual({'MALICIOUS_IPADDR'}, h.types())
            self.sleep.assert_called_once_with(15)

    def test_handleEvent_clean_ip_emits_nothing(self):
        with self.harness(target='8.8.8.8', target_type='IP_ADDRESS', publicapi=False) as h:
            h.route(API + r'ip_addresses/8\.8\.8\.8$', json=fixture_json('sfp_virustotal/ip_8.8.8.8_clean.json'))

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual([], h.emitted())
            self.sleep.assert_not_called()

    def test_handleEvent_internet_name_reports_subdomains(self):
        with self.harness() as h:
            h.route(API + r'domains/spiderfoot\.net\?relationships=subdomains,siblings$',
                    json=fixture_json('sfp_virustotal/domain_spiderfoot.net_relationships.json'))
            h.dns_answer('A', 'www.spiderfoot.net', ['134.209.41.85'])

            h.run('INTERNET_NAME', 'spiderfoot.net')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['www.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual(['docs.spiderfoot.net'], h.data('INTERNET_NAME_UNRESOLVED'))
            self.assertEqual({'INTERNET_NAME', 'INTERNET_NAME_UNRESOLVED'}, h.types())

    def test_handleEvent_malicious_host_with_siblings_outside_target(self):
        with self.harness(target='www.spiderfoot.net', verify=False) as h:
            h.route(API + r'domains/www\.spiderfoot\.net\?relationships=', json=fixture_json('sfp_virustotal/domain_www.spiderfoot.net_malicious.json'))

            h.run('INTERNET_NAME', 'www.spiderfoot.net')

            self.assertEqual(['VirusTotal [www.spiderfoot.net]\n<SFURL>https://www.virustotal.com/gui/domain/www.spiderfoot.net</SFURL>'],
                             h.data('MALICIOUS_INTERNET_NAME'))
            self.assertEqual(['cdn.www.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual(['docs.spiderfoot.net', 'spiderfoot.net'], h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual(['spiderfoot.net'], h.data('AFFILIATE_DOMAIN_NAME'))

    def test_handleEvent_cohost_does_not_request_relationships(self):
        with self.harness() as h:
            h.route(API + r'domains/www\.spiderfoot\.net$', json=fixture_json('sfp_virustotal/domain_www.spiderfoot.net_malicious.json'))

            h.run('CO_HOSTED_SITE', 'www.spiderfoot.net')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['VirusTotal [www.spiderfoot.net]\n<SFURL>https://www.virustotal.com/gui/domain/www.spiderfoot.net</SFURL>'],
                             h.data('MALICIOUS_COHOST'))
            self.assertEqual({'MALICIOUS_COHOST'}, h.types())

    def test_handleEvent_netblock_checks_each_address(self):
        with self.harness(target='31.139.65.244/31', target_type='NETBLOCK_OWNER') as h:
            h.route(API + r'ip_addresses/31\.139\.65\.244$', json=fixture_json('sfp_virustotal/ip_8.8.8.8_clean.json'))
            h.route(API + r'ip_addresses/31\.139\.65\.245$', json=fixture_json('sfp_virustotal/ip_31.139.65.245_malicious.json'))

            h.run('NETBLOCK_OWNER', '31.139.65.244/31')

            self.assertEqual(2, len(h.requests))
            # A detection inside an owned netblock is a netblock finding.
            self.assertEqual(['VirusTotal [31.139.65.245]\n<SFURL>https://www.virustotal.com/gui/ip-address/31.139.65.245</SFURL>'],
                             h.data('MALICIOUS_NETBLOCK'))
            self.assertEqual({'MALICIOUS_NETBLOCK'}, h.types())
            for e in h.emitted():
                self.assertEqual('31.139.65.244/31', e.sourceEvent.data)

    def test_handleEvent_subnet_neighbour_is_not_reported_as_target_ip(self):
        with self.harness(target='31.139.65.244', target_type='IP_ADDRESS') as h:
            h.route(API + r'ip_addresses/31\.139\.65\.244$', json=fixture_json('sfp_virustotal/ip_8.8.8.8_clean.json'))
            h.route(API + r'ip_addresses/31\.139\.65\.245$', json=fixture_json('sfp_virustotal/ip_31.139.65.245_malicious.json'))

            h.run('NETBLOCK_MEMBER', '31.139.65.244/31')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['VirusTotal [31.139.65.245]\n<SFURL>https://www.virustotal.com/gui/ip-address/31.139.65.245</SFURL>'],
                             h.data('MALICIOUS_SUBNET'))
            self.assertEqual({'MALICIOUS_SUBNET'}, h.types())

    def test_handleEvent_subnet_lookup_disabled_makes_no_requests(self):
        with self.harness(target='31.139.65.244', target_type='IP_ADDRESS', subnetlookup=False) as h:
            h.run('NETBLOCK_MEMBER', '31.139.65.244/31')
            self.assertEqual([], h.requests)

    def test_handleEvent_not_found_and_malformed_emit_nothing(self):
        for resp in ({'text': fixture_text('sfp_virustotal/not_found.json'), 'code': 404},
                     {'text': '<html>', 'code': 200},
                     {'json': {'error': 'no data'}, 'code': 200}):
            with self.subTest(resp=resp):
                with self.harness() as h:
                    h.route(API, **resp)
                    h.run('INTERNET_NAME', 'zz9q-notreal.spiderfoot.net')
                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)

    def test_handleEvent_rejected_key_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_virustotal/wrong_credentials.json'), code=401)

            h.run('IP_ADDRESS', '8.8.8.8')
            h.run('IP_ADDRESS', '8.8.4.4')

            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_quota_exceeded_sets_errorState(self):
        with self.harness(target='31.139.65.244/31', target_type='NETBLOCK_OWNER') as h:
            h.route(API, text=fixture_text('sfp_virustotal/quota_exceeded.json'), code=429)

            h.run('NETBLOCK_OWNER', '31.139.65.244/31')

            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
