# Fixtures (test/unit/modules/fixtures/sfp_mnemonic/), real replies of the keyless
# Mnemonic PassiveDNS v3 API captured 2026-11-29:
#   ipv6_2606_4700_4700__1111.json  https://api.mnemonic.no/pdns/v3/2606:4700:4700::1111?limit=4&offset=0
#                                   trimmed to the two Cloudflare records (limit/size rewritten to 2)
#   spiderfoot.net.json             https://api.mnemonic.no/pdns/v3/spiderfoot.net?limit=500&offset=0 (complete)
#   google.com_partial.json         https://api.mnemonic.no/pdns/v3/google.com?limit=50&offset=0, first two
#                                   records; large result sets come back flagged 'partialResult' with
#                                   lastSeenTimestamp zeroed
#   not_found.json                  https://api.mnemonic.no/pdns/v3/nonexistent-zz9q.example?limit=5
import time
import unittest
from unittest import mock


from modules.sfp_mnemonic import sfp_mnemonic
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', 'one', '// ===END ICANN DOMAINS===']
API = r'^https://api\.mnemonic\.no/pdns/v3/'


class TestModuleMnemonic(unittest.TestCase):

    def test_opts(self):
        module = sfp_mnemonic()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_mnemonic()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_mnemonic()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_mnemonic()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        patcher = mock.patch('modules.sfp_mnemonic.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, target='cloudflare-dns.com', target_type='INTERNET_NAME', **opts):
        return ModuleHarness(sfp_mnemonic, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'maxage': 36500, **opts},
                             target_value=target, target_type=target_type)

    def test_handleEvent_ip_reports_hosts_resolving_to_it_and_pages(self):
        v6 = '2606:4700:4700::1111'
        with self.harness(per_page=2) as h:
            h.route(API + r'2606:4700:4700::1111\?limit=2&offset=0$', json=fixture_json('sfp_mnemonic/ipv6_2606_4700_4700__1111.json'))
            h.route(API + r'2606:4700:4700::1111\?limit=2&offset=2$', json=fixture_json('sfp_mnemonic/not_found.json'))
            h.dns_answer('AAAA', 'one.one.one.one', [v6])
            h.dns_answer('AAAA', '1dot1dot1dot1.cloudflare-dns.com', [v6])

            h.run('IPV6_ADDRESS', v6)

            # A full first page makes the module fetch the next one.
            self.assertEqual(2, len(h.requests))
            self.assertEqual([], h.unmatched)
            self.assertEqual(['1dot1dot1dot1.cloudflare-dns.com'], h.data('INTERNET_NAME'))
            self.assertEqual(['one.one.one.one'], h.data('CO_HOSTED_SITE'))
            self.assertEqual({'INTERNET_NAME', 'CO_HOSTED_SITE'}, h.types())

    def test_handleEvent_ip_verify_drops_hosts_that_no_longer_resolve_there(self):
        with self.harness(per_page=500) as h:
            h.route(API, json=fixture_json('sfp_mnemonic/ipv6_2606_4700_4700__1111.json'))
            h.dns_answer('AAAA', 'one.one.one.one', ['2606:4700:4700::1001'])

            h.run('IPV6_ADDRESS', '2606:4700:4700::1111')

            self.assertEqual([], h.emitted())

    def test_handleEvent_ip_cohostsamedomain_reports_target_hosts_as_cohosts(self):
        with self.harness(per_page=500, verify=False, cohostsamedomain=True) as h:
            h.route(API, json=fixture_json('sfp_mnemonic/ipv6_2606_4700_4700__1111.json'))

            h.run('IPV6_ADDRESS', '2606:4700:4700::1111')

            self.assertEqual(['1dot1dot1dot1.cloudflare-dns.com', 'one.one.one.one'], h.data('CO_HOSTED_SITE'))
            self.assertEqual({'CO_HOSTED_SITE'}, h.types())

    def test_handleEvent_domain_reports_addresses_and_aliases(self):
        with self.harness(target='spiderfoot.net', verify=False) as h:
            h.route(API + r'spiderfoot\.net\?limit=500&offset=0$', json=fixture_json('sfp_mnemonic/spiderfoot.net.json'))

            h.run('DOMAIN_NAME', 'spiderfoot.net')

            # Four records is less than a page: no second request.
            self.assertEqual(1, len(h.requests))
            self.assertEqual(['134.209.41.85', '104.236.67.238', '69.197.147.163'], h.data('IP_ADDRESS'))
            self.assertEqual(['www.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual({'IP_ADDRESS', 'INTERNET_NAME'}, h.types())
            for e in h.emitted():
                self.assertEqual('spiderfoot.net', e.sourceEvent.data)

    def test_handleEvent_domain_verify_reports_unresolvable_alias(self):
        with self.harness(target='spiderfoot.net', verify=True) as h:
            h.route(API, json=fixture_json('sfp_mnemonic/spiderfoot.net.json'))

            h.run('DOMAIN_NAME', 'spiderfoot.net')

            # With verify on, stale A records are not reported as current addresses.
            self.assertEqual([], h.data('IP_ADDRESS'))
            self.assertEqual(['www.spiderfoot.net'], h.data('INTERNET_NAME_UNRESOLVED'))

    def test_handleEvent_skips_records_older_than_maxage(self):
        # The newest spiderfoot.net record was last seen in 2024.
        with self.harness(target='spiderfoot.net', verify=False, maxage=1) as h:
            h.route(API, json=fixture_json('sfp_mnemonic/spiderfoot.net.json'))

            h.run('DOMAIN_NAME', 'spiderfoot.net')

            self.assertEqual([], h.emitted())

    def test_handleEvent_partial_results_fall_back_to_last_updated(self):
        fixture = fixture_json('sfp_mnemonic/google.com_partial.json')
        self.assertEqual(0, fixture['data'][0]['lastSeenTimestamp'])
        updated = min(r['lastUpdatedTimestamp'] for r in fixture['data'])
        maxage = int((time.time() * 1000 - updated) / 86400000) + 30

        with self.harness(target='google.com', verify=False, maxage=maxage) as h:
            h.route(API, json=fixture)

            h.run('DOMAIN_NAME', 'google.com')

            self.assertEqual(['142.251.14.138', '142.251.14.139'], h.data('IP_ADDRESS'))

    def test_handleEvent_not_found_emits_nothing(self):
        with self.harness(target='spiderfoot.net') as h:
            h.route(API, json=fixture_json('sfp_mnemonic/not_found.json'))

            h.run('INTERNET_NAME', 'nonexistent-zz9q.spiderfoot.net')

            self.assertEqual([], h.emitted())
            self.assertEqual(1, len(h.requests))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_and_failed_responses_emit_nothing(self):
        for resp in ({'text': '<html>busy</html>'}, {'text': None, 'code': 500}, {'json': ['not', 'a', 'dict']}):
            with self.subTest(resp=resp):
                with self.harness(target='spiderfoot.net') as h:
                    h.route(API, **resp)

                    h.run('DOMAIN_NAME', 'spiderfoot.net')

                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)

    def test_handleEvent_resource_limit_sets_errorState(self):
        with self.harness(target='spiderfoot.net') as h:
            h.route(API, json={'responseCode': 402, 'data': [], 'messages': [{'messageTemplate': 'resource.limit.exceeded'}]})

            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertTrue(h.module.errorState)

            h.run('DOMAIN_NAME', 'www.spiderfoot.net')
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.emitted())
