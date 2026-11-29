# Fixtures (sfp_cloudflaredns/):
#   responses.json - real answers from 1.1.1.1 for Families, Malware (1.1.1.2)
#   and Malware + Adult (1.1.1.3), captured with dnspython dns.query.udp() on
#   2026-11-29 for Cloudflare's documented test domains:
#   malware.testcategory.com -> 0.0.0.0 on both, nudity.testcategory.com ->
#   0.0.0.0 on 1.1.1.3 only, example.com unfiltered.
import unittest

from modules.sfp_cloudflaredns import sfp_cloudflaredns
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

RESPONSES = fixture_json('sfp_cloudflaredns/responses.json')['responses']


class TestModuleCloudflaredns(unittest.TestCase):

    def test_opts(self):
        module = sfp_cloudflaredns()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_cloudflaredns()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_cloudflaredns()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_cloudflaredns()
        self.assertIsInstance(module.producedEvents(), list)

    def run_module(self, event_type, host, responses=RESPONSES):
        with ModuleHarness(sfp_cloudflaredns, self.default_options) as h:
            server = h.dns_server(responses)
            events = h.run(event_type, host)
        return events, server.queries

    def test_handleEvent_malware_block_is_blacklisted_and_malicious(self):
        events, queries = self.run_module('INTERNET_NAME', 'malware.testcategory.com')
        self.assertEqual([
            ('BLACKLISTED_INTERNET_NAME', 'CloudFlare - Malware [malware.testcategory.com]'),
            ('MALICIOUS_INTERNET_NAME', 'CloudFlare - Malware [malware.testcategory.com]'),
        ], [(e.eventType, e.data) for e in events])
        self.assertTrue(all(e.sourceEvent.data == 'malware.testcategory.com' for e in events))
        self.assertEqual([('1.1.1.2', 'malware.testcategory.com', 'A')], queries)

    def test_handleEvent_family_only_block_is_blacklisted(self):
        events, queries = self.run_module('AFFILIATE_INTERNET_NAME', 'nudity.testcategory.com')
        self.assertEqual([('BLACKLISTED_AFFILIATE_INTERNET_NAME', 'CloudFlare - Family [nudity.testcategory.com]')],
                         [(e.eventType, e.data) for e in events])
        self.assertEqual(['1.1.1.2', '1.1.1.3'], [q[0] for q in queries])

    def test_handleEvent_malware_block_found_when_family_servers_fail(self):
        responses = {k: v for k, v in RESPONSES.items() if not k.startswith('1.1.1.3 ')}
        events, _ = self.run_module('CO_HOSTED_SITE', 'malware.testcategory.com', responses)
        self.assertEqual(['BLACKLISTED_COHOST', 'MALICIOUS_COHOST'], [e.eventType for e in events])

    def test_handleEvent_unfiltered_host_should_not_return_event(self):
        events, queries = self.run_module('INTERNET_NAME', 'example.com')
        self.assertEqual([], events)
        self.assertEqual(['1.1.1.2', '1.1.1.3'], [q[0] for q in queries])

    def test_handleEvent_no_answer_from_malware_servers_should_not_return_event(self):
        responses = {k: v for k, v in RESPONSES.items() if not k.startswith('1.1.1.2 ')}
        events, queries = self.run_module('INTERNET_NAME', 'nudity.testcategory.com', responses)
        self.assertEqual([], events)
        self.assertEqual(['1.1.1.2', '1.0.0.2'], [q[0] for q in queries])
