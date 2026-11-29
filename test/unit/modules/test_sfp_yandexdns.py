# Fixtures (sfp_yandexdns/):
#   responses.json - real answers from Yandex DNS Family (77.88.8.7), captured
#   with dnspython dns.query.udp() on 2026-11-29: pornhub.com -> CNAME
#   safe2.yandex.ru -> 93.158.134.250 (adult block page), example.com
#   unfiltered. 'infected.example.com' is synthesised from that CNAME shape,
#   pointed at safe1.yandex.ru (213.180.193.250, captured the same day), because
#   no stable public domain trips the Yandex malware filter.
import unittest

from modules.sfp_yandexdns import sfp_yandexdns
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

RESPONSES = fixture_json('sfp_yandexdns/responses.json')['responses']


class TestModuleYandexdns(unittest.TestCase):

    def test_opts(self):
        module = sfp_yandexdns()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_yandexdns()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_yandexdns()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_yandexdns()
        self.assertIsInstance(module.producedEvents(), list)

    def run_module(self, event_type, host, responses=RESPONSES):
        with ModuleHarness(sfp_yandexdns, self.default_options) as h:
            server = h.dns_server(responses)
            events = h.run(event_type, host)
        return [(e.eventType, e.data) for e in events], server.queries

    def test_handleEvent_adult_block_page_cname_is_blacklisted_only(self):
        events, queries = self.run_module('INTERNET_NAME', 'pornhub.com')
        self.assertEqual([('BLACKLISTED_INTERNET_NAME', 'Yandex - Adult [pornhub.com]')], events)
        self.assertEqual([('77.88.8.7', 'pornhub.com', 'A')], queries)

    def test_handleEvent_infected_block_page_is_malicious(self):
        events, _ = self.run_module('AFFILIATE_INTERNET_NAME', 'infected.example.com')
        self.assertEqual([
            ('BLACKLISTED_AFFILIATE_INTERNET_NAME', 'Yandex - Infected [infected.example.com]'),
            ('MALICIOUS_AFFILIATE_INTERNET_NAME', 'Yandex - Infected [infected.example.com]'),
        ], events)

    def test_handleEvent_cohost_type(self):
        events, _ = self.run_module('CO_HOSTED_SITE', 'pornhub.com')
        self.assertEqual([('BLACKLISTED_COHOST', 'Yandex - Adult [pornhub.com]')], events)

    def test_handleEvent_secondary_server_used_when_primary_times_out(self):
        responses = {k.replace('77.88.8.7', '77.88.8.3'): v for k, v in RESPONSES.items()}
        events, queries = self.run_module('INTERNET_NAME', 'pornhub.com', responses)
        self.assertEqual([('BLACKLISTED_INTERNET_NAME', 'Yandex - Adult [pornhub.com]')], events)
        self.assertEqual(['77.88.8.7', '77.88.8.3'], [q[0] for q in queries])

    def test_handleEvent_unfiltered_host_should_not_return_event(self):
        events, _ = self.run_module('INTERNET_NAME', 'example.com')
        self.assertEqual([], events)

    def test_handleEvent_resolver_timeout_should_not_return_event(self):
        events, _ = self.run_module('INTERNET_NAME', 'pornhub.com', responses={})
        self.assertEqual([], events)
