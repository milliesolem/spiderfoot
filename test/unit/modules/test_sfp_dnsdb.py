# Fixtures (test/unit/modules/fixtures/sfp_dnsdb/) are built from the example
# results in the DomainTools DNSDB API v2 reference, read 2026-11-29
# (https://docs.domaintools.com/api/dnsdb/api-reference-v2/ and
# https://docs.domaintools.com/api/dnsdb/streaming-protocol/), in its Streaming
# API Framing: {"cond":"begin"}, {"obj":...} lines, {} keep-alives, a final cond.
#   rrset_name_farsightsecurity.com.ndjson - NS objects of example 2, the A/AAAA/MX
#                                            values of examples 3, 5 and 8 in rrset
#                                            form, the DS object of example 10
#   rdata_name_farsightsecurity.com.ndjson - an NS object (example 7) and a CNAME
#                                            object in the documented rdata schema
#   rdata_ip_104.244.13.104.ndjson         - example 3 with the keep-alives of example 4
#   no_results.ndjson                      - example 11 (HTTP 200, begin + succeeded)
#   bad_api_key.txt                        - the text/plain 403 body api.dnsdb.info
#                                            returned for an invalid key on 2026-11-29
import unittest

from modules.sfp_dnsdb import sfp_dnsdb
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text

API = r'^https://api\.dnsdb\.info/dnsdb/v2/lookup/'


class TestModuleDnsDb(unittest.TestCase):

    def test_opts(self):
        module = sfp_dnsdb()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_dnsdb()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_dnsdb()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_dnsdb()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_dnsdb()
        module.setup(sf, dict())

        target_value = "example target value"
        target_type = "IP_ADDRESS"
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = "ROOT"
        event_data = "example data"
        event_module = ""
        source_event = ""
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def harness(self, **opts):
        h = ModuleHarness(sfp_dnsdb, self.default_options, opts={'api_key': 'k', **opts},
                          target_value='farsightsecurity.com', target_type='INTERNET_NAME')
        h.dns_answer('A', 'farsightsecurity.com', ['104.244.13.104'])
        h.dns_answer('AAAA', 'farsightsecurity.com', ['2620:11c:f004::104'])
        return h

    def test_handleEvent_no_api_key_makes_no_request(self):
        with ModuleHarness(sfp_dnsdb, self.default_options, target_value='farsightsecurity.com') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'farsightsecurity.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)

    def test_handleEvent_domain_rrset_and_rdata(self):
        with self.harness() as h:
            h.route(API + r'rrset/name/farsightsecurity\.com',
                    text=fixture_text('sfp_dnsdb/rrset_name_farsightsecurity.com.ndjson'))
            h.route(API + r'rdata/name/farsightsecurity\.com',
                    text=fixture_text('sfp_dnsdb/rdata_name_farsightsecurity.com.ndjson'))
            h.dns_answer('A', 'www.farsighsecurity.com', ['104.244.13.104'])

            h.run('DOMAIN_NAME', 'farsightsecurity.com')

            self.assertEqual(['ns.lah1.vix.com', 'ns1.isc-sns.net', 'ns2.isc-sns.com', 'ns3.isc-sns.info',
                              'ns5.dnsmadeeasy.com', 'ns6.dnsmadeeasy.com', 'ns7.dnsmadeeasy.com'],
                             h.data('PROVIDER_DNS'))
            self.assertEqual(['104.244.13.104'], h.data('IP_ADDRESS'))
            # AAAA records used to be dropped unless the address was a target alias.
            self.assertEqual(['2620:11c:f004::104'], h.data('IPV6_ADDRESS'))
            self.assertEqual(['hq.fsi.io'], h.data('PROVIDER_MAIL'))
            # Names CNAMEd to the domain are co-hosted; the NS row of the rdata
            # lookup (a zone delegated to a server of that name) is not.
            self.assertEqual(['www.farsighsecurity.com'], h.data('CO_HOSTED_SITE'))
            self.assertEqual(2, len(h.data('RAW_RIR_DATA')))
            # No event is sent twice (a CNAME row used to re-send the previous event).
            self.assertEqual(len(h.emitted()), len({(e.eventType, e.data) for e in h.emitted()}))

            self.assertEqual({'Accept': 'application/x-ndjson', 'X-API-Key': 'k'}, h.requests[0]['headers'])

    def test_handleEvent_verify_drops_stale_addresses(self):
        with self.harness() as h:
            h.dns_answer('A', 'farsightsecurity.com', ['104.244.14.108'])
            h.dns_answer('AAAA', 'farsightsecurity.com', [])
            h.route(API + r'rrset/name/', text=fixture_text('sfp_dnsdb/rrset_name_farsightsecurity.com.ndjson'))
            h.route(API + r'rdata/name/', text=fixture_text('sfp_dnsdb/no_results.ndjson'))
            h.run('DOMAIN_NAME', 'farsightsecurity.com')
            self.assertEqual([], h.data('IP_ADDRESS'))
            self.assertEqual([], h.data('IPV6_ADDRESS'))
            self.assertEqual(7, len(h.data('PROVIDER_DNS')))

    def test_handleEvent_age_limit(self):
        with self.harness(age_limit_days=30) as h:
            h.route(API + r'rrset/name/', text=fixture_text('sfp_dnsdb/rrset_name_farsightsecurity.com.ndjson'))
            h.route(API + r'rdata/name/', text=fixture_text('sfp_dnsdb/rdata_name_farsightsecurity.com.ndjson'))
            h.run('DOMAIN_NAME', 'farsightsecurity.com')
            # The documentation examples were last seen in 2013-2018.
            self.assertEqual(['RAW_RIR_DATA', 'RAW_RIR_DATA'], [e.eventType for e in h.emitted()])

    def test_handleEvent_ip_rdata_with_keepalives(self):
        with self.harness() as h:
            h.route(API + r'rdata/ip/104\.244\.13\.104', text=fixture_text('sfp_dnsdb/rdata_ip_104.244.13.104.ndjson'))
            h.dns_answer('A', 'www.farsighsecurity.com', ['104.244.13.104'])

            h.run('IP_ADDRESS', '104.244.13.104')

            self.assertEqual(['farsightsecurity.com'], h.data('INTERNET_NAME'))
            self.assertEqual(['www.farsighsecurity.com'], h.data('CO_HOSTED_SITE'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_handleEvent_ip_cohost_that_moved_is_dropped(self):
        with self.harness() as h:
            h.route(API + r'rdata/ip/', text=fixture_text('sfp_dnsdb/rdata_ip_104.244.13.104.ndjson'))
            h.run('IP_ADDRESS', '104.244.13.104')
            self.assertEqual([], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_no_results(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_dnsdb/no_results.ndjson'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'farsightsecurity.com'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_bad_api_key_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_dnsdb/bad_api_key.txt'), code=403)
            self.assertEqual([], h.run('DOMAIN_NAME', 'farsightsecurity.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.run('IP_ADDRESS', '104.244.13.104'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_quota_exceeded_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text='Error: Rate limit exceeded', code=429)
            self.assertEqual([], h.run('IP_ADDRESS', '104.244.13.104'))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_malformed_response(self):
        with self.harness() as h:
            h.route(API, text='{"cond":"begin"}\n<html>gateway error</html>')
            self.assertEqual([], h.run('IP_ADDRESS', '104.244.13.104'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_server_error(self):
        with self.harness() as h:
            h.route(API, text='<html>Internal Server Error</html>', code=500)
            self.assertEqual([], h.run('IP_ADDRESS', '104.244.13.104'))
