# Fixtures (sfp_quad9/):
#   responses.json - real answers from Quad9 (9.9.9.9), captured with dnspython
#   dns.query.udp() on 2026-11-29: the WICAR malware test site malware.wicar.org
#   and Cisco's test domain examplemalwaredomain.com -> NXDOMAIN (blocked; both
#   resolve on 8.8.8.8), example.com -> A and AAAA answers. Block NXDOMAINs
#   carry no SOA record and no RA flag; intranet.spiderfoot.net, which does not
#   exist in public DNS, gets a real NXDOMAIN with the spiderfoot.net. SOA.
import unittest

import dns.resolver

from modules.sfp_quad9 import sfp_quad9
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

RESPONSES = fixture_json('sfp_quad9/responses.json')['responses']

# What the system resolver says, so the module knows the host really exists.
REAL_ADDRESSES = {
    'malware.wicar.org': ['208.94.116.246'],
    'examplemalwaredomain.com': ['146.112.59.12'],
    'example.com': ['104.20.23.154'],
    # Resolvable only on an internal (split-horizon) resolver.
    'intranet.spiderfoot.net': ['10.0.0.5'],
}


def text(host):
    return f"Quad9 [{host}]\n<SFURL>https://quad9.net/result/?url={host}</SFURL>"


class TestModuleQuad9(unittest.TestCase):

    def test_opts(self):
        module = sfp_quad9()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_quad9()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_quad9()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_quad9()
        self.assertIsInstance(module.producedEvents(), list)

    def run_module(self, event_type, host, responses=RESPONSES, ipv4=True, ipv6=False):
        with ModuleHarness(sfp_quad9, self.default_options) as h:
            server = h.dns_server(responses)
            if ipv4:
                h.dns_answer('A', host, REAL_ADDRESSES.get(host, ['192.0.2.1']))
            if ipv6:
                h.dns_answer('AAAA', host, ['2001:db8::1'])
            events = h.run(event_type, host)
        return events, server.queries

    def test_handleEvent_nxdomain_for_resolvable_host_is_blacklisted_and_malicious(self):
        events, queries = self.run_module('INTERNET_NAME', 'malware.wicar.org')
        self.assertEqual([
            ('BLACKLISTED_INTERNET_NAME', text('malware.wicar.org')),
            ('MALICIOUS_INTERNET_NAME', text('malware.wicar.org')),
        ], [(e.eventType, e.data) for e in events])
        self.assertTrue(all(e.sourceEvent.data == 'malware.wicar.org' for e in events))
        self.assertEqual([('9.9.9.9', 'malware.wicar.org', 'A')], queries)

    def test_handleEvent_affiliate_and_cohost_types(self):
        events, _ = self.run_module('AFFILIATE_INTERNET_NAME', 'examplemalwaredomain.com')
        self.assertEqual(['BLACKLISTED_AFFILIATE_INTERNET_NAME', 'MALICIOUS_AFFILIATE_INTERNET_NAME'],
                         [e.eventType for e in events])
        events, _ = self.run_module('CO_HOSTED_SITE', 'examplemalwaredomain.com')
        self.assertEqual(['BLACKLISTED_COHOST', 'MALICIOUS_COHOST'], [e.eventType for e in events])

    def test_handleEvent_secondary_server_used_when_primary_times_out(self):
        responses = {k.replace('9.9.9.9', '149.112.112.112'): v for k, v in RESPONSES.items()}
        events, queries = self.run_module('INTERNET_NAME', 'malware.wicar.org', responses)
        self.assertEqual(2, len(events))
        self.assertEqual(['9.9.9.9', '149.112.112.112'], [q[0] for q in queries])

    def test_handleEvent_unblocked_host_should_not_return_event(self):
        events, _ = self.run_module('INTERNET_NAME', 'example.com')
        self.assertEqual([], events)

    def test_handleEvent_resolver_timeout_should_not_return_event(self):
        # A Quad9 timeout used to be reported as a block, flagging hosts as malicious.
        events, queries = self.run_module('INTERNET_NAME', 'example.com', responses={})
        self.assertEqual([], events)
        self.assertEqual(['9.9.9.9', '149.112.112.112'], [q[0] for q in queries])

    def test_handleEvent_unresolvable_host_is_not_checked(self):
        events, queries = self.run_module('INTERNET_NAME', 'malware.wicar.org', ipv4=False)
        self.assertEqual([], events)
        self.assertEqual([], queries)

    def test_handleEvent_ipv6_only_host_is_checked_with_aaaa_query(self):
        # Without an A record, an A query would come back empty and say nothing.
        events, queries = self.run_module('INTERNET_NAME', 'example.com', ipv4=False, ipv6=True)
        self.assertEqual([], events)
        self.assertEqual([('9.9.9.9', 'example.com', 'AAAA')], queries)

    def test_handleEvent_host_missing_from_public_dns_is_not_a_block(self):
        # A host that resolves locally (internal DNS, /etc/hosts) gets a real
        # NXDOMAIN from Quad9; that used to be reported as a malicious host.
        events, queries = self.run_module('INTERNET_NAME', 'intranet.spiderfoot.net')
        self.assertEqual([], events)
        self.assertEqual([('9.9.9.9', 'intranet.spiderfoot.net', 'A')], queries)

    def test_query_tells_block_from_real_nxdomain(self):
        with ModuleHarness(sfp_quad9, self.default_options) as h:
            h.dns_server(RESPONSES)
            self.assertIs(False, h.module.query('malware.wicar.org'))
            self.assertIsNone(h.module.query('intranet.spiderfoot.net'))
            self.assertIs(True, h.module.query('example.com'))
            self.assertIsNone(h.module.query('spiderfoot.net'))

    def test_isFilterResponse_without_responses_counts_as_block(self):
        self.assertTrue(sfp_quad9.isFilterResponse(dns.resolver.NXDOMAIN()))
