# Fixtures (sfp_dns_for_family/):
#   responses.json - real answers from the DNS for Family servers 94.130.180.225
#   and 78.47.64.161, captured with dnspython dns.query.udp() on 2026-11-29:
#   pornhub.com -> 0.0.0.0 (blocked), example.com unfiltered.
import unittest

from modules.sfp_dns_for_family import sfp_dns_for_family
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

RESPONSES = fixture_json('sfp_dns_for_family/responses.json')['responses']


class TestModuleDnsForFamily(unittest.TestCase):

    def test_opts(self):
        module = sfp_dns_for_family()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_dns_for_family()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_dns_for_family()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_dns_for_family()
        self.assertIsInstance(module.producedEvents(), list)

    def run_module(self, event_type, host, responses=RESPONSES):
        with ModuleHarness(sfp_dns_for_family, self.default_options) as h:
            server = h.dns_server(responses)
            events = h.run(event_type, host)
        return events, server.queries

    def test_handleEvent_null_answer_is_blacklisted(self):
        events, queries = self.run_module('INTERNET_NAME', 'pornhub.com')
        self.assertEqual([('BLACKLISTED_INTERNET_NAME', 'DNS for Family [pornhub.com]')],
                         [(e.eventType, e.data) for e in events])
        self.assertEqual('pornhub.com', events[0].sourceEvent.data)
        self.assertEqual([('94.130.180.225', 'pornhub.com', 'A')], queries)

    def test_handleEvent_secondary_server_used_when_primary_times_out(self):
        responses = {k: v for k, v in RESPONSES.items() if not k.startswith('94.130.180.225 ')}
        events, queries = self.run_module('CO_HOSTED_SITE', 'pornhub.com', responses)
        self.assertEqual([('BLACKLISTED_COHOST', 'DNS for Family [pornhub.com]')],
                         [(e.eventType, e.data) for e in events])
        self.assertEqual(['94.130.180.225', '78.47.64.161'], [q[0] for q in queries])

    def test_handleEvent_legacy_block_page_answer_is_blacklisted(self):
        responses = {
            '94.130.180.225 adult.example.com A': RESPONSES['94.130.180.225 pornhub.com A']
            .replace('pornhub.com.', 'adult.example.com.').replace('0.0.0.0', '159.69.10.249'),
        }
        events, _ = self.run_module('AFFILIATE_INTERNET_NAME', 'adult.example.com', responses)
        self.assertEqual([('BLACKLISTED_AFFILIATE_INTERNET_NAME', 'DNS for Family [adult.example.com]')],
                         [(e.eventType, e.data) for e in events])

    def test_handleEvent_unfiltered_host_should_not_return_event(self):
        events, _ = self.run_module('INTERNET_NAME', 'example.com')
        self.assertEqual([], events)

    def test_handleEvent_resolver_timeout_should_not_return_event(self):
        events, queries = self.run_module('INTERNET_NAME', 'pornhub.com', responses={})
        self.assertEqual([], events)
        self.assertEqual(2, len(queries))
