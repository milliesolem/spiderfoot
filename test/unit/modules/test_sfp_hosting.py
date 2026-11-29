# Fixtures (test/unit/modules/fixtures/sfp_hosting/):
#   datacenters.csv   eight real lines (kept in file order) of
#                     https://raw.githubusercontent.com/growlfm/ipcat/main/datacenters.csv captured
#                     2026-11-29, including a quoted provider name that contains a comma
import unittest

from modules.sfp_hosting import sfp_hosting
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

LIST = r'^https://raw\.githubusercontent\.com/growlfm/ipcat/main/datacenters\.csv$'


class TestModuleHosting(unittest.TestCase):

    def test_opts(self):
        module = sfp_hosting()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_hosting()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_hosting()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_hosting()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self):
        return ModuleHarness(sfp_hosting, self.default_options, opts=dict(self.default_options),
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_ip_in_hosting_range_emits_provider(self):
        with self.harness() as h:
            h.route(LIST, text=fixture_text('sfp_hosting/datacenters.csv'))

            events = h.run('IP_ADDRESS', '104.18.26.120')

            self.assertEqual(['PROVIDER_HOSTING'], [e.eventType for e in events])
            self.assertEqual(['Cloudflare Inc: https://www.cloudflare.com/'], h.data('PROVIDER_HOSTING'))
            self.assertEqual('104.18.26.120', events[0].sourceEvent.data)
            self.assertEqual([], h.unmatched)

    def test_handleEvent_range_bounds_are_inclusive(self):
        with self.harness() as h:
            h.route(LIST, text=fixture_text('sfp_hosting/datacenters.csv'))

            h.run('IP_ADDRESS', '5.9.0.0')
            h.run('IP_ADDRESS', '5.9.255.255')
            h.run('IP_ADDRESS', '1.178.1.0')

            self.assertEqual(['Hetzner Online AG: http://www.hetzner.de/',
                              'Hetzner Online AG: http://www.hetzner.de/',
                              'Amazon AWS: http://www.amazon.com/aws/'], h.data('PROVIDER_HOSTING'))

    def test_handleEvent_quoted_provider_name_with_comma(self):
        with self.harness() as h:
            h.route(LIST, text=fixture_text('sfp_hosting/datacenters.csv'))

            h.run('IP_ADDRESS', '64.5.60.1')

            self.assertEqual(['ThePlanet.com Internet Services, Inc.: http://theplanet.com'], h.data('PROVIDER_HOSTING'))

    def test_handleEvent_list_is_downloaded_once_and_cached(self):
        with self.harness() as h:
            h.route(LIST, text=fixture_text('sfp_hosting/datacenters.csv'))

            h.run('IP_ADDRESS', '34.0.10.10')
            h.run('IP_ADDRESS', '5.101.100.1')

            self.assertEqual(1, len(h.requests))
            self.assertEqual(fixture_text('sfp_hosting/datacenters.csv'), h.cache['sfipcat_growlfm'])
            self.assertEqual(['Google Cloud: https://cloud.google.com/',
                              'DigitalOcean: https://www.digitalocean.com/'], h.data('PROVIDER_HOSTING'))

    def test_handleEvent_uses_cached_list_without_fetching(self):
        with self.harness() as h:
            h.cache['sfipcat_growlfm'] = fixture_text('sfp_hosting/datacenters.csv')

            h.run('IP_ADDRESS', '104.16.0.1')

            self.assertEqual([], h.requests)
            self.assertEqual(['Cloudflare Inc: https://www.cloudflare.com/'], h.data('PROVIDER_HOSTING'))

    def test_handleEvent_ip_outside_all_ranges_emits_nothing(self):
        with self.harness() as h:
            h.route(LIST, text=fixture_text('sfp_hosting/datacenters.csv'))

            for ip in ['1.1.1.1', '1.178.2.0', '5.8.255.255', '200.1.1.1', '0.0.0.1']:
                self.assertEqual([], h.run('IP_ADDRESS', ip))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_lines_are_skipped(self):
        content = 'not,a,valid\n' + 'x.x.x.x,1.2.3.4,Bad,http://bad/\n' + fixture_text('sfp_hosting/datacenters.csv')
        with self.harness() as h:
            h.route(LIST, text=content)

            h.run('IP_ADDRESS', '104.16.0.0')

            self.assertEqual(['Cloudflare Inc: https://www.cloudflare.com/'], h.data('PROVIDER_HOSTING'))

    def test_handleEvent_nested_ranges_still_match_the_enclosing_range(self):
        # Synthetic: the live list has no overlaps today, but it is regenerated
        # several times a week and a nested block must not hide its parent.
        content = ('10.0.0.0,10.255.255.255,Outer Cloud,https://outer.example/\n'
                   '10.1.0.0,10.1.0.255,Inner Hosting,https://inner.example/\n'
                   + fixture_text('sfp_hosting/datacenters.csv'))
        with self.harness() as h:
            h.route(LIST, text=content)

            h.run('IP_ADDRESS', '10.2.0.1')
            h.run('IP_ADDRESS', '10.1.0.7')
            h.run('IP_ADDRESS', '10.0.0.0')
            self.assertEqual([], h.run('IP_ADDRESS', '11.0.0.0'))

            self.assertEqual(['Outer Cloud: https://outer.example/',
                              'Inner Hosting: https://inner.example/',
                              'Outer Cloud: https://outer.example/'], h.data('PROVIDER_HOSTING'))

    def test_handleEvent_ipv6_address_is_ignored(self):
        with self.harness() as h:
            h.route(LIST, text=fixture_text('sfp_hosting/datacenters.csv'))

            self.assertEqual([], h.run('IP_ADDRESS', '2606:4700::6810:1a78'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_download_failure_sets_errorState(self):
        for resp in [dict(text=None, code=None), dict(text='404: Not Found', code=404), dict(text='<html></html>')]:
            with self.subTest(resp=resp), self.harness() as h:
                h.route(LIST, **resp)

                self.assertEqual([], h.run('IP_ADDRESS', '104.16.0.1'))
                self.assertTrue(h.module.errorState)
                # Later events do not hammer the list again.
                h.run('IP_ADDRESS', '104.16.0.2')
                self.assertEqual(1, len(h.requests))
                self.assertNotIn('sfipcat_growlfm', h.cache)
