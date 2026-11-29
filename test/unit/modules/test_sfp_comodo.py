# Fixtures (sfp_comodo/):
#   responses.json - real answers from the Comodo Secure DNS servers 8.26.56.26
#   and 8.20.247.20, captured with dnspython dns.query.udp() on 2026-11-29.
#   For Cisco's phishing test domain internetbadguys.com, 8.20.247.20 answers
#   with the warning page address 52.15.96.207 (warn.recursive.dnsbycomodo.com,
#   "Warning: Unsafe Website Blocked!") while 8.26.56.26 gave the real address.
import unittest

from modules.sfp_comodo import sfp_comodo
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

RESPONSES = fixture_json('sfp_comodo/responses.json')['responses']


class TestModuleComodo(unittest.TestCase):

    def test_opts(self):
        module = sfp_comodo()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_comodo()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_comodo()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_comodo()
        self.assertIsInstance(module.producedEvents(), list)

    def run_module(self, event_type, host, responses=RESPONSES):
        with ModuleHarness(sfp_comodo, self.default_options) as h:
            server = h.dns_server(responses)
            events = h.run(event_type, host)
        return events, server.queries

    def test_handleEvent_warning_page_answer_is_blacklisted_and_malicious(self):
        events, queries = self.run_module('INTERNET_NAME', 'internetbadguys.com')
        self.assertEqual([
            ('BLACKLISTED_INTERNET_NAME', 'Comodo Secure DNS [internetbadguys.com]'),
            ('MALICIOUS_INTERNET_NAME', 'Comodo Secure DNS [internetbadguys.com]'),
        ], [(e.eventType, e.data) for e in events])
        self.assertTrue(all(e.sourceEvent.data == 'internetbadguys.com' for e in events))
        self.assertEqual([('8.26.56.26', 'internetbadguys.com', 'A'), ('8.20.247.20', 'internetbadguys.com', 'A')],
                         queries)

    def test_handleEvent_block_on_first_server_skips_second(self):
        responses = dict(RESPONSES)
        responses['8.26.56.26 internetbadguys.com A'] = RESPONSES['8.20.247.20 internetbadguys.com A']
        events, queries = self.run_module('AFFILIATE_INTERNET_NAME', 'internetbadguys.com', responses)
        self.assertEqual(['BLACKLISTED_AFFILIATE_INTERNET_NAME', 'MALICIOUS_AFFILIATE_INTERNET_NAME'],
                         [e.eventType for e in events])
        self.assertEqual(['8.26.56.26'], [q[0] for q in queries])

    def test_handleEvent_unfiltered_host_should_not_return_event(self):
        events, queries = self.run_module('CO_HOSTED_SITE', 'example.com')
        self.assertEqual([], events)
        self.assertEqual(['8.26.56.26', '8.20.247.20'], [q[0] for q in queries])

    def test_handleEvent_resolver_timeouts_should_not_return_event(self):
        # The service drops many queries; a timeout used to be reported as a block.
        events, queries = self.run_module('INTERNET_NAME', 'example.com', responses={})
        self.assertEqual([], events)
        self.assertEqual(2, len(queries))

    def test_handleEvent_nxdomain_should_not_return_event(self):
        events, _ = self.run_module('INTERNET_NAME', 'nonexistent-sf-test-xyz-123.com')
        self.assertEqual([], events)

    def test_query_reports_block_state_per_server(self):
        with ModuleHarness(sfp_comodo, self.default_options) as h:
            h.dns_server(RESPONSES)
            self.assertIs(True, h.module.query('8.20.247.20', 'internetbadguys.com'))
            self.assertIs(False, h.module.query('8.26.56.26', 'internetbadguys.com'))
            self.assertIsNone(h.module.query('8.26.56.26', 'spiderfoot.net'))
