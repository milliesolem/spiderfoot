# Fixtures (sfp_opendns/):
#   responses.json - real answers from OpenDNS FamilyShield (208.67.222.123),
#   captured with dnspython dns.query.udp() on 2026-11-29: pornhub.com ->
#   146.112.61.106 (content category block page), Cisco's phishing test domain
#   internetbadguys.com -> 146.112.61.108 (phishing block page), example.com
#   unfiltered.
import unittest

from modules.sfp_opendns import sfp_opendns
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

RESPONSES = fixture_json('sfp_opendns/responses.json')['responses']


class TestModuleOpendns(unittest.TestCase):

    def test_opts(self):
        module = sfp_opendns()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_opendns()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_opendns()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_opendns()
        self.assertIsInstance(module.producedEvents(), list)

    def run_module(self, event_type, host, responses=RESPONSES):
        with ModuleHarness(sfp_opendns, self.default_options) as h:
            server = h.dns_server(responses)
            events = h.run(event_type, host)
        return [(e.eventType, e.data) for e in events], server.queries

    def test_handleEvent_adult_block_page_is_blacklisted_only(self):
        events, queries = self.run_module('INTERNET_NAME', 'pornhub.com')
        self.assertEqual([('BLACKLISTED_INTERNET_NAME', 'OpenDNS - Adult [pornhub.com]')], events)
        self.assertEqual([('208.67.222.123', 'pornhub.com', 'A')], queries)

    def test_handleEvent_phishing_block_page_is_malicious(self):
        events, _ = self.run_module('AFFILIATE_INTERNET_NAME', 'internetbadguys.com')
        self.assertEqual([
            ('BLACKLISTED_AFFILIATE_INTERNET_NAME', 'OpenDNS - Phishing [internetbadguys.com]'),
            ('MALICIOUS_AFFILIATE_INTERNET_NAME', 'OpenDNS - Phishing [internetbadguys.com]'),
        ], events)

    def test_handleEvent_domain_list_block_page_is_blacklisted_only(self):
        responses = {
            '208.67.222.123 blocked.example.com A': RESPONSES['208.67.222.123 pornhub.com A']
            .replace('pornhub.com.', 'blocked.example.com.').replace('146.112.61.106', '146.112.61.104'),
        }
        events, _ = self.run_module('CO_HOSTED_SITE', 'blocked.example.com', responses)
        self.assertEqual([('BLACKLISTED_COHOST', 'OpenDNS - Blocked [blocked.example.com]')], events)

    def test_handleEvent_secondary_server_used_when_primary_times_out(self):
        responses = {k.replace('208.67.222.123', '208.67.220.123'): v for k, v in RESPONSES.items()}
        events, queries = self.run_module('INTERNET_NAME', 'pornhub.com', responses)
        self.assertEqual([('BLACKLISTED_INTERNET_NAME', 'OpenDNS - Adult [pornhub.com]')], events)
        self.assertEqual(['208.67.222.123', '208.67.220.123'], [q[0] for q in queries])

    def test_handleEvent_unfiltered_host_should_not_return_event(self):
        events, _ = self.run_module('INTERNET_NAME', 'example.com')
        self.assertEqual([], events)

    def test_handleEvent_resolver_timeout_should_not_return_event(self):
        events, _ = self.run_module('INTERNET_NAME', 'pornhub.com', responses={})
        self.assertEqual([], events)
