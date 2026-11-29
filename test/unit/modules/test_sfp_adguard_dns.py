# Fixtures (sfp_adguard_dns/):
#   responses.json - real answers from the AdGuard DNS Default (94.140.14.14)
#   and Family Protection (94.140.14.15, 94.140.15.16) resolvers, captured with
#   dnspython dns.query.udp() on 2026-11-29: doubleclick.net -> 0.0.0.0 (ad
#   filter), malware.wicar.org -> 94.140.14.33 (security block page),
#   pornhub.com -> 94.140.14.35 on Family only, example.com unfiltered. The
#   Family server 94.140.14.15 gives the same 0.0.0.0 / 94.140.14.33 answers
#   for doubleclick.net / malware.wicar.org as the Default servers.
import unittest

from modules.sfp_adguard_dns import sfp_adguard_dns
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

RESPONSES = fixture_json('sfp_adguard_dns/responses.json')['responses']


class TestModuleAdGuardDns(unittest.TestCase):

    def test_opts(self):
        module = sfp_adguard_dns()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_adguard_dns()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_adguard_dns()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_adguard_dns()
        self.assertIsInstance(module.producedEvents(), list)

    def run_module(self, event_type, host, responses=RESPONSES):
        with ModuleHarness(sfp_adguard_dns, self.default_options) as h:
            server = h.dns_server(responses)
            events = h.run(event_type, host)
        return events, server.queries

    def test_handleEvent_ad_domain_blocked_by_default_filter(self):
        events, queries = self.run_module('INTERNET_NAME', 'doubleclick.net')
        self.assertEqual([('BLACKLISTED_INTERNET_NAME', 'AdGuard - Default Filter [doubleclick.net]')],
                         [(e.eventType, e.data) for e in events])
        self.assertEqual('doubleclick.net', events[0].sourceEvent.data)
        # A host blocked by the default servers is not looked up again on the family servers.
        self.assertEqual([('94.140.14.14', 'doubleclick.net', 'A')], queries)

    def test_handleEvent_security_block_page_is_malicious(self):
        events, _ = self.run_module('AFFILIATE_INTERNET_NAME', 'malware.wicar.org')
        self.assertEqual([
            ('BLACKLISTED_AFFILIATE_INTERNET_NAME', 'AdGuard - Default Filter [malware.wicar.org]'),
            ('MALICIOUS_AFFILIATE_INTERNET_NAME', 'AdGuard - Default Filter [malware.wicar.org]'),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_adult_domain_blocked_by_family_filter(self):
        events, queries = self.run_module('CO_HOSTED_SITE', 'pornhub.com')
        self.assertEqual([('BLACKLISTED_COHOST', 'AdGuard - Family Filter [pornhub.com]')],
                         [(e.eventType, e.data) for e in events])
        self.assertEqual([('94.140.14.14', 'pornhub.com', 'A'), ('94.140.14.15', 'pornhub.com', 'A')], queries)

    def test_handleEvent_secondary_family_server_answers_when_primary_times_out(self):
        responses = {k: v for k, v in RESPONSES.items() if not k.startswith('94.140.14.15 ')}
        events, queries = self.run_module('INTERNET_NAME', 'pornhub.com', responses)
        self.assertEqual(['AdGuard - Family Filter [pornhub.com]'], [e.data for e in events])
        self.assertIn(('94.140.15.16', 'pornhub.com', 'A'), queries)

    def without_default_servers(self):
        return {k: v for k, v in RESPONSES.items() if not k.startswith(('94.140.14.14 ', '94.140.15.15 '))}

    def test_handleEvent_family_server_answer_with_default_filter_address_is_not_called_family_block(self):
        # The family servers apply the default filter too; when the default
        # servers do not answer, a 0.0.0.0 there is still a default filter block.
        events, queries = self.run_module('INTERNET_NAME', 'doubleclick.net', self.without_default_servers())
        self.assertEqual([('BLACKLISTED_INTERNET_NAME', 'AdGuard - Default Filter [doubleclick.net]')],
                         [(e.eventType, e.data) for e in events])
        self.assertEqual(['94.140.14.14', '94.140.15.15', '94.140.14.15'], [q[0] for q in queries])

    def test_handleEvent_security_block_page_from_family_server_is_malicious(self):
        events, _ = self.run_module('CO_HOSTED_SITE', 'malware.wicar.org', self.without_default_servers())
        self.assertEqual([
            ('BLACKLISTED_COHOST', 'AdGuard - Default Filter [malware.wicar.org]'),
            ('MALICIOUS_COHOST', 'AdGuard - Default Filter [malware.wicar.org]'),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_family_block_page_is_family_block_without_default_answer(self):
        events, _ = self.run_module('INTERNET_NAME', 'pornhub.com', self.without_default_servers())
        self.assertEqual([('BLACKLISTED_INTERNET_NAME', 'AdGuard - Family Filter [pornhub.com]')],
                         [(e.eventType, e.data) for e in events])

    def test_handleEvent_unfiltered_host_should_not_return_event(self):
        events, queries = self.run_module('INTERNET_NAME', 'example.com')
        self.assertEqual([], events)
        self.assertEqual(2, len(queries))

    def test_handleEvent_resolver_timeout_should_not_return_event(self):
        events, queries = self.run_module('INTERNET_NAME', 'doubleclick.net', responses={})
        self.assertEqual([], events)
        self.assertEqual({'94.140.14.14', '94.140.15.15', '94.140.14.15', '94.140.15.16'}, {q[0] for q in queries})

    def test_handleEvent_duplicate_and_unexpected_events_are_skipped(self):
        with ModuleHarness(sfp_adguard_dns, self.default_options) as h:
            server = h.dns_server(RESPONSES)
            self.assertEqual(1, len(h.run('INTERNET_NAME', 'doubleclick.net')))
            self.assertEqual([], h.run('INTERNET_NAME', 'doubleclick.net'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'pornhub.com'))
        self.assertEqual(1, len(server.queries))
