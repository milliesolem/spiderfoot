# Fixtures (sfp_cleanbrowsing/):
#   responses.json - real answers from the CleanBrowsing Security (185.228.168.9),
#   Adult (185.228.168.10, 185.228.169.11) and Family (185.228.168.168) filters,
#   captured with dnspython dns.query.udp() on 2026-11-29:
#   examplemalwaredomain.com -> NXDOMAIN on Security, pornhub.com -> NXDOMAIN on
#   the Adult primary and 185.228.168.254 (block page) on its secondary,
#   reddit.com -> NXDOMAIN on Family only, example.com unfiltered. Block
#   NXDOMAINs carry an SOA for the blocked name (cleanbrowsing.rpz.noc.org);
#   intranet.spiderfoot.net, which does not exist in public DNS, gets a real
#   NXDOMAIN with the spiderfoot.net. SOA on every filter.
import unittest

import dns.resolver

from modules.sfp_cleanbrowsing import sfp_cleanbrowsing
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

RESPONSES = fixture_json('sfp_cleanbrowsing/responses.json')['responses']

# What the system resolver says, so the module knows the host really exists.
REAL_ADDRESSES = {
    'examplemalwaredomain.com': ['146.112.59.12'],
    'pornhub.com': ['66.254.114.41'],
    'reddit.com': ['151.101.1.140'],
    'example.com': ['104.20.23.154'],
    # Resolvable only on an internal (split-horizon) resolver.
    'intranet.spiderfoot.net': ['10.0.0.5'],
}


class TestModuleCleanbrowsing(unittest.TestCase):

    def test_opts(self):
        module = sfp_cleanbrowsing()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_cleanbrowsing()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_cleanbrowsing()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_cleanbrowsing()
        self.assertIsInstance(module.producedEvents(), list)

    def run_module(self, event_type, host, responses=RESPONSES, ipv4=True, ipv6=False):
        with ModuleHarness(sfp_cleanbrowsing, self.default_options) as h:
            server = h.dns_server(responses)
            if ipv4:
                h.dns_answer('A', host, REAL_ADDRESSES.get(host, ['192.0.2.1']))
            if ipv6:
                h.dns_answer('AAAA', host, ['2001:db8::1'])
            events = h.run(event_type, host)
        return [(e.eventType, e.data) for e in events], server.queries

    def test_handleEvent_security_filter_block_is_malicious(self):
        events, queries = self.run_module('INTERNET_NAME', 'examplemalwaredomain.com')
        self.assertEqual([
            ('BLACKLISTED_INTERNET_NAME', 'CleanBrowsing DNS - Security [examplemalwaredomain.com]'),
            ('MALICIOUS_INTERNET_NAME', 'CleanBrowsing DNS - Security [examplemalwaredomain.com]'),
        ], events)
        self.assertEqual([('185.228.168.9', 'examplemalwaredomain.com', 'A')], queries)

    def test_handleEvent_adult_filter_block(self):
        events, queries = self.run_module('INTERNET_NAME', 'pornhub.com')
        self.assertEqual([('BLACKLISTED_INTERNET_NAME', 'CleanBrowsing DNS - Adult [pornhub.com]')], events)
        self.assertEqual(['185.228.168.9', '185.228.168.10'], [q[0] for q in queries])

    def test_handleEvent_block_page_answer_from_secondary_is_a_block(self):
        responses = {k: v for k, v in RESPONSES.items() if not k.startswith('185.228.168.10 ')}
        events, queries = self.run_module('CO_HOSTED_SITE', 'pornhub.com', responses)
        self.assertEqual([('BLACKLISTED_COHOST', 'CleanBrowsing DNS - Adult [pornhub.com]')], events)
        self.assertIn(('185.228.169.11', 'pornhub.com', 'A'), queries)

    def test_handleEvent_family_filter_block(self):
        events, _ = self.run_module('AFFILIATE_INTERNET_NAME', 'reddit.com')
        self.assertEqual([('BLACKLISTED_AFFILIATE_INTERNET_NAME', 'CleanBrowsing DNS - Family [reddit.com]')], events)

    def test_handleEvent_unfiltered_host_should_not_return_event(self):
        events, queries = self.run_module('INTERNET_NAME', 'example.com')
        self.assertEqual([], events)
        self.assertEqual(['185.228.168.9', '185.228.168.10', '185.228.168.168'], [q[0] for q in queries])

    def test_handleEvent_unresolvable_host_is_not_checked(self):
        events, queries = self.run_module('INTERNET_NAME', 'examplemalwaredomain.com', ipv4=False)
        self.assertEqual([], events)
        self.assertEqual([], queries)

    def test_handleEvent_resolver_timeouts_should_not_return_event(self):
        # Previously any resolver failure counted as a block, flagging every host as malicious.
        events, queries = self.run_module('INTERNET_NAME', 'example.com', responses={})
        self.assertEqual([], events)
        self.assertEqual(6, len(queries))

    def test_handleEvent_ipv6_only_host_is_checked_with_aaaa_queries(self):
        events, queries = self.run_module('INTERNET_NAME', 'example.com', ipv4=False, ipv6=True)
        self.assertEqual([], events)
        self.assertEqual({'AAAA'}, {q[2] for q in queries})
        self.assertEqual(('185.228.168.9', 'example.com', 'AAAA'), queries[0])

    def test_handleEvent_host_missing_from_public_dns_is_not_a_block(self):
        # A host that resolves locally (internal DNS, /etc/hosts) gets a real
        # NXDOMAIN from every filter; that must not be read as a block.
        events, queries = self.run_module('INTERNET_NAME', 'intranet.spiderfoot.net')
        self.assertEqual([], events)
        self.assertEqual(['185.228.168.9', '185.228.168.10', '185.228.168.168'], [q[0] for q in queries])

    def test_query_tells_rpz_block_from_real_nxdomain(self):
        with ModuleHarness(sfp_cleanbrowsing, self.default_options) as h:
            h.dns_server(RESPONSES)
            self.assertIs(False, h.module.querySecurityDNS('examplemalwaredomain.com'))
            self.assertIsNone(h.module.querySecurityDNS('intranet.spiderfoot.net'))
            self.assertIs(True, h.module.querySecurityDNS('example.com'))

    def test_isFilterResponse_without_responses_counts_as_block(self):
        self.assertTrue(sfp_cleanbrowsing.isFilterResponse(dns.resolver.NXDOMAIN()))
