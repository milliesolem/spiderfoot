# Fixtures (test/unit/modules/fixtures/sfp_robtex/), captured 2026-11-29 from the free API:
#   ipquery_8.8.8.8.json       https://freeapi.robtex.com/ipquery/8.8.8.8, 'pas' cut to four records
#                              and their third-party host names replaced with example domains
#   ipquery_193.0.6.139.json   https://freeapi.robtex.com/ipquery/193.0.6.139 (no DNS records)
#   ipquery_notanip.json       https://freeapi.robtex.com/ipquery/notanip
import json
import unittest
from unittest import mock

from modules.sfp_robtex import sfp_robtex
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

IPQUERY = r'^https://freeapi\.robtex\.com/ipquery/'


class TestModuleRobtex(unittest.TestCase):

    def test_opts(self):
        module = sfp_robtex()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_robtex()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_robtex()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_robtex()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        patcher = mock.patch('modules.sfp_robtex.time.sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_robtex, self.default_options, opts={**self.default_options, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def resolve_all(self, h, ip='8.8.8.8'):
        for host in ['example.com', 'example.net', 'example.org', 'www.spiderfoot.net']:
            h.dns_answer('A', host, [ip])

    def test_handleEvent_ip_emits_verified_cohosts(self):
        with self.harness() as h:
            h.route(IPQUERY + r'8\.8\.8\.8$', text=fixture_text('sfp_robtex/ipquery_8.8.8.8.json'))
            self.resolve_all(h)
            h.dns_answer('A', 'example.org', ['93.184.215.14'])

            events = h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['RAW_RIR_DATA', 'CO_HOSTED_SITE', 'CO_HOSTED_SITE'], [e.eventType for e in events])
            # www.spiderfoot.net is on the target domain and example.org no longer resolves here.
            self.assertEqual(['example.com', 'example.net'], h.data('CO_HOSTED_SITE'))
            self.assertEqual(fixture_json('sfp_robtex/ipquery_8.8.8.8.json'), json.loads(h.data('RAW_RIR_DATA')[0]))
            for e in events:
                self.assertEqual('8.8.8.8', e.sourceEvent.data)

    def test_handleEvent_active_dns_records_are_reported_too(self):
        data = fixture_json('sfp_robtex/ipquery_8.8.8.8.json')
        data['act'] = [{'o': 'dns.google', 't': 1795933556}, {'o': 'example.com', 't': 1795933556}]
        with self.harness(verify=False) as h:
            h.route(IPQUERY, json=data)

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual(['dns.google', 'example.com', 'example.net', 'example.org'], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_cohostsamedomain_and_maxcohost(self):
        with self.harness(verify=False, cohostsamedomain=True, maxcohost=3) as h:
            h.route(IPQUERY, text=fixture_text('sfp_robtex/ipquery_8.8.8.8.json'))

            h.run('IP_ADDRESS', '8.8.8.8')
            h.run('IP_ADDRESS', '8.8.4.4')

            self.assertEqual(['example.com', 'example.net', 'example.org'], h.data('CO_HOSTED_SITE'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_netblock_creates_one_ip_parent_per_address(self):
        with self.harness(netblocklookup=True, maxnetblock=31) as h:
            h.route(IPQUERY + r'8\.8\.8\.8$', text=fixture_text('sfp_robtex/ipquery_8.8.8.8.json'))
            h.route(IPQUERY + r'8\.8\.8\.9$', text=fixture_text('sfp_robtex/ipquery_193.0.6.139.json'))
            self.resolve_all(h)

            h.run('NETBLOCK_OWNER', '8.8.8.8/31')

            self.assertEqual(2, len(h.requests))
            self.assertEqual(['8.8.8.8'], h.data('IP_ADDRESS'))
            ip_event = h.emitted('IP_ADDRESS')[0]
            self.assertEqual('8.8.8.8/31', ip_event.sourceEvent.data)
            self.assertEqual(['example.com', 'example.net', 'example.org'], h.data('CO_HOSTED_SITE'))
            for e in h.emitted('CO_HOSTED_SITE'):
                self.assertIs(ip_event, e.sourceEvent)

    def test_handleEvent_ipv6_netblock_owner_uses_ipv6_parent(self):
        with self.harness(netblocklookup=True, maxv6netblock=128, verify=False) as h:
            h.route(IPQUERY, text=fixture_text('sfp_robtex/ipquery_8.8.8.8.json'))

            h.run('NETBLOCKV6_OWNER', '2001:4860:4860::8888/128')

            self.assertEqual(['2001:4860:4860::8888'], h.data('IPV6_ADDRESS'))
            self.assertEqual(3, len(h.data('CO_HOSTED_SITE')))
            for e in h.emitted('CO_HOSTED_SITE'):
                self.assertEqual('IPV6_ADDRESS', e.sourceEvent.eventType)

    def test_handleEvent_member_netblock_does_not_claim_its_addresses(self):
        # A netblock the target merely sits in holds other people's addresses:
        # co-hosts stay on the netblock and no IP_ADDRESS/IPV6_ADDRESS is emitted.
        for event_type, netblock, opt in [('NETBLOCK_MEMBER', '8.8.8.8/32', {'maxsubnet': 32}),
                                          ('NETBLOCKV6_MEMBER', '2001:4860:4860::8888/128', {'maxv6subnet': 128})]:
            with self.subTest(event_type=event_type), self.harness(subnetlookup=True, verify=False, **opt) as h:
                h.route(IPQUERY, text=fixture_text('sfp_robtex/ipquery_8.8.8.8.json'))

                h.run(event_type, netblock)

                self.assertEqual(set(), h.types() & {'IP_ADDRESS', 'IPV6_ADDRESS'})
                self.assertEqual(['example.com', 'example.net', 'example.org'], h.data('CO_HOSTED_SITE'))
                for e in h.emitted('CO_HOSTED_SITE'):
                    self.assertEqual(netblock, e.sourceEvent.data)

    def test_handleEvent_server_errors_retry_three_times_then_set_errorState(self):
        with self.harness() as h:
            h.route(IPQUERY, text='<html>502 Bad Gateway</html>', code=502)

            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertEqual(3, len(h.requests))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_transient_error_then_success(self):
        with self.harness(verify=False) as h:
            h.route(IPQUERY, text='busy', code=503, times=1)
            h.route(IPQUERY, text=fixture_text('sfp_robtex/ipquery_8.8.8.8.json'))

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual(2, len(h.requests))
            self.assertEqual(3, len(h.data('CO_HOSTED_SITE')))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_netblock_lookup_is_off_by_default_and_size_limited(self):
        with self.harness() as h:
            self.assertEqual([], h.run('NETBLOCK_OWNER', '8.8.8.0/30'))
        with self.harness(netblocklookup=True, maxnetblock=24) as h:
            self.assertEqual([], h.run('NETBLOCK_OWNER', '8.8.0.0/16'))
            self.assertEqual([], h.requests)

    def test_handleEvent_ip_without_dns_records_emits_raw_data_only(self):
        with self.harness() as h:
            h.route(IPQUERY, text=fixture_text('sfp_robtex/ipquery_193.0.6.139.json'))

            events = h.run('IP_ADDRESS', '193.0.6.139')

            self.assertEqual(['RAW_RIR_DATA'], [e.eventType for e in events])

    def test_handleEvent_404_does_not_loop(self):
        with self.harness() as h:
            h.route(IPQUERY, text='Not Found', code=404)

            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertEqual(1, len(h.requests))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rate_limit_sets_errorState_without_retrying(self):
        for body in [dict(json={'status': 'ratelimited'}), dict(text='Too Many Requests', code=429)]:
            with self.subTest(body=body), self.harness() as h:
                h.route(IPQUERY, **body)

                self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
                self.assertTrue(h.module.errorState)
                self.assertEqual(1, len(h.requests))
                h.run('IP_ADDRESS', '1.1.1.1')
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_unreachable_api_retries_then_sets_errorState(self):
        with self.harness() as h:
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertEqual(3, len(h.requests))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_malformed_reply_emits_nothing(self):
        for body in [dict(text='<html>oops</html>'), dict(json=['x']), dict(text=fixture_text('sfp_robtex/ipquery_notanip.json'))]:
            with self.subTest(body=body), self.harness() as h:
                h.route(IPQUERY, **body)
                events = h.run('IP_ADDRESS', '8.8.8.8')
                self.assertEqual([], [e for e in events if e.eventType != 'RAW_RIR_DATA'])
                self.assertFalse(h.module.errorState)
