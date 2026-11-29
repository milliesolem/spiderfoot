# Fixtures (test/unit/modules/fixtures/sfp_threatminer/). Every threatminer.org host has answered
# with Cloudflare "error code: 522" (origin unreachable) since at least 2026-11-29, so the API replies
# come from the Internet Archive:
#   host_216.58.213.110_pdns.json   https://api.threatminer.org/v2/host.php?q=216.58.213.110&rt=2 as archived
#                                   2024-04-14 (web.archive.org/web/20240414121650id_/...), six of 4808 rows kept
#   not_found.json                  https://api.threatminer.org/v2/domain.php?q=vwrm.com&rt=5 as archived 2024-09-13
#   domain_google.com_subdomains.json  rt=5 reply in the shape documented at https://www.threatminer.org/api.php
#                                   (archived 2025-01-14): status_code/status_message/results, results a list of names
#   cloudflare_522.txt              live reply of https://api.threatminer.org/ on 2026-11-29
import unittest
from unittest import mock

from modules.sfp_threatminer import sfp_threatminer
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://api\.threatminer\.org/v2/'
COHOSTS = ['i9.ytimg.com', 'cse.google.ru', 'www.youtube-nocookie.com', 'www.youtube.com', 'img.youtube.com']


class TestModuleThreatminer(unittest.TestCase):

    def test_opts(self):
        module = sfp_threatminer()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_threatminer()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_threatminer()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_threatminer()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        patcher = mock.patch('modules.sfp_threatminer.time.sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_threatminer, self.default_options,
                             opts={**self.default_options, 'age_limit_days': 0, **opts},
                             target_value='google.com', target_type='INTERNET_NAME')

    def test_handleEvent_ip_passive_dns_reports_hosts_and_cohosts(self):
        with self.harness() as h:
            h.route(API + r'host\.php\?q=216\.58\.213\.110&rt=2$', json=fixture_json('sfp_threatminer/host_216.58.213.110_pdns.json'))
            h.dns_answer('A', 'sites.google.com', ['142.250.180.14'])

            h.run('IP_ADDRESS', '216.58.213.110')

            self.assertEqual(['sites.google.com'], h.data('INTERNET_NAME'))
            self.assertEqual(COHOSTS, h.data('CO_HOSTED_SITE'))
            self.assertEqual({'INTERNET_NAME', 'CO_HOSTED_SITE'}, h.types())
            # The documented limit is 10 queries per minute.
            self.sleep.assert_called_with(6)

    def test_handleEvent_ip_unresolvable_target_host(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_threatminer/host_216.58.213.110_pdns.json'))

            h.run('IP_ADDRESS', '216.58.213.110')

            self.assertEqual(['sites.google.com'], h.data('INTERNET_NAME_UNRESOLVED'))

    def test_handleEvent_ip_old_records_are_skipped(self):
        # The archived records were last seen in 2020-2021.
        with self.harness(age_limit_days=90) as h:
            h.route(API, json=fixture_json('sfp_threatminer/host_216.58.213.110_pdns.json'))

            h.run('IP_ADDRESS', '216.58.213.110')

            self.assertEqual([], h.emitted())

    def test_handleEvent_netblock_continues_past_addresses_without_data(self):
        with self.harness(netblocklookup=True) as h:
            h.route(API + r'host\.php\?q=216\.58\.213\.110&', json=fixture_json('sfp_threatminer/not_found.json'))
            h.route(API + r'host\.php\?q=216\.58\.213\.111&', json=fixture_json('sfp_threatminer/host_216.58.213.110_pdns.json'))

            h.run('NETBLOCK_OWNER', '216.58.213.110/31')

            self.assertEqual(2, len(h.requests))
            self.assertEqual(COHOSTS, h.data('CO_HOSTED_SITE'))

    def test_handleEvent_domain_reports_target_subdomains(self):
        with self.harness() as h:
            h.route(API + r'domain\.php\?q=google\.com&rt=5$', json=fixture_json('sfp_threatminer/domain_google.com_subdomains.json'))
            h.dns_answer('A', 'mail.google.com', ['142.250.180.5'])
            h.dns_answer('AAAA', 'docs.google.com', ['2a00:1450:4009:81f::200e'])

            h.run('DOMAIN_NAME', 'google.com')

            self.assertEqual(['mail.google.com', 'docs.google.com'], h.data('INTERNET_NAME'))
            # The trailing dot is dropped; www.youtube.com is not on the target domain.
            self.assertEqual(['accounts.google.com'], h.data('INTERNET_NAME_UNRESOLVED'))

    def test_handleEvent_domain_without_verify_reports_all_as_resolved(self):
        with self.harness(verify=False) as h:
            h.route(API, json=fixture_json('sfp_threatminer/domain_google.com_subdomains.json'))

            h.run('DOMAIN_NAME', 'google.com')

            self.assertEqual(['mail.google.com', 'docs.google.com', 'accounts.google.com'], h.data('INTERNET_NAME'))

    def test_handleEvent_not_found_emits_nothing(self):
        with self.harness() as h:
            h.route(API, json=fixture_json('sfp_threatminer/not_found.json'))

            h.run('DOMAIN_NAME', 'google.com')
            h.run('IP_ADDRESS', '216.58.213.110')

            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text='<html></html>')

            h.run('IP_ADDRESS', '216.58.213.110')

            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)

    def test_handleEvent_service_down_sets_errorState(self):
        with self.harness(netblocklookup=True) as h:
            h.route(API, text=fixture_text('sfp_threatminer/cloudflare_522.txt'), code=522)

            h.run('NETBLOCK_OWNER', '216.58.213.110/31')
            h.run('DOMAIN_NAME', 'google.com')

            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.emitted())

    def test_handleEvent_unreachable_sets_errorState(self):
        with self.harness() as h:
            h.run('IP_ADDRESS', '216.58.213.110')

            self.assertEqual(1, len(h.unmatched))
            self.assertTrue(h.module.errorState)
