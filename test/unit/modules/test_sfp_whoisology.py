# Fixtures (test/unit/modules/fixtures/sfp_whoisology/), 2026-11-29:
#   Whoisology publishes no public API reference or sample payload (the API page is behind an account,
#   and whoisology.com answers this test host's network with Cloudflare "error code: 1005"), so:
#   flat_email.json      hand-built in the shape the module parses ({"domains": [{"domain_name": ...}]}),
#                        the request=flat API documented by the community client
#                        https://github.com/pentestify/whoisology (README "API Docs")
#   flat_no_match.json   hand-built empty result
#   flat_error.json      hand-built error body without a domains list
#   cloudflare_1005.txt  real HTTP 403 body of https://whoisology.com/api?... captured 2026-11-29
import unittest

from modules.sfp_whoisology import sfp_whoisology
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://whoisology\.com/api\?'
TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', '// ===END ICANN DOMAINS===']


class TestModuleWhoisology(unittest.TestCase):

    def test_opts(self):
        module = sfp_whoisology()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_whoisology()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_whoisology()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_whoisology()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_whoisology()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'IP_ADDRESS'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def harness(self, **opts):
        return ModuleHarness(sfp_whoisology, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k', **opts},
                             target_value='example.com', target_type='INTERNET_NAME')

    def test_handleEvent_no_api_key_makes_no_request(self):
        with ModuleHarness(sfp_whoisology, self.default_options, opts=self.default_options) as h:
            h.run('EMAILADDR', 'domain@example.com')
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_handleEvent_emailaddr_emits_affiliates(self):
        with self.harness() as h:
            h.route(API + r'auth=k&request=flat&field=email&value=domain%40example\.com&level=Registrant%7CAdmin%7CTec%7CBilling%7COther$',
                    json=fixture_json('sfp_whoisology/flat_email.json'))

            h.run('EMAILADDR', 'domain@example.com')

            self.assertEqual([], h.unmatched)
            # example.com is the target itself, not an affiliate
            names = ['example.net', 'example.org']
            self.assertEqual(names, h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual(names, h.data('AFFILIATE_DOMAIN_NAME'))
            self.assertEqual({'AFFILIATE_INTERNET_NAME', 'AFFILIATE_DOMAIN_NAME'}, h.types())

    def test_handleEvent_cloudflare_block_sets_errorState_and_stops(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_whoisology/cloudflare_1005.txt'), code=403)
            h.run('EMAILADDR', 'domain@example.com')
            h.run('EMAILADDR', 'other@example.com')
            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_no_match_or_bad_bodies_emit_nothing(self):
        bodies = [
            fixture_text('sfp_whoisology/flat_no_match.json'),
            fixture_text('sfp_whoisology/flat_error.json'),
            'not json',
            '[]',
        ]
        for body in bodies:
            with self.subTest(body=body[:20]):
                with self.harness() as h:
                    h.route(API, text=body)
                    h.run('EMAILADDR', 'domain@example.com')
                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)

    def test_handleEvent_human_name_target_keeps_all_affiliates(self):
        # SpiderFootTarget.matches() is True for anything when the target is a HUMAN_NAME
        with ModuleHarness(sfp_whoisology, self.default_options,
                           opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k'},
                           target_value='Example Person', target_type='HUMAN_NAME') as h:
            h.route(API, json=fixture_json('sfp_whoisology/flat_email.json'))
            h.run('EMAILADDR', 'domain@example.com')
            self.assertEqual(['example.com', 'example.net', 'example.org'], h.data('AFFILIATE_INTERNET_NAME'))
