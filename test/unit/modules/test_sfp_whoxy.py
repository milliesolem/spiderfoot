# Fixtures (test/unit/modules/fixtures/sfp_whoxy/), read 2026-11-29:
#   reverse_whois_batch1.json  the official sample output https://www.whoxy.com/sample/reverseWhois.json
#                              linked from https://www.whoxy.com/reverse-whois/, trimmed to three records
#                              (registrant contacts dropped), one name upper-cased, search identifier
#                              switched to an e-mail; it carries the documented top-level search_after cursor
#   reverse_whois_batch2.json  hand-built final batch following the cursor rules of the same page: echoes the
#                              cursor in search_identifier.after and has no top-level search_after
#   invalid_api_key.json       real body of https://api.whoxy.com/?key=invalid&reverse=whois&email=...
#                              (HTTP 200, status 0), identical to https://www.whoxy.com/sample/apiError.json
import unittest

from modules.sfp_whoxy import sfp_whoxy
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text, response

API = r'^https://api\.whoxy\.com/\?'
TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'email', 'net', '// ===END ICANN DOMAINS===']
CURSOR = '1419408000000_2037489'


class TestModuleWhoxy(unittest.TestCase):

    def test_opts(self):
        module = sfp_whoxy()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_whoxy()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_whoxy()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_whoxy()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_whoxy()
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
        return ModuleHarness(sfp_whoxy, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k', **opts},
                             target_value='example.com', target_type='INTERNET_NAME')

    def test_handleEvent_no_api_key_makes_no_request(self):
        with ModuleHarness(sfp_whoxy, self.default_options, opts=self.default_options) as h:
            h.run('EMAILADDR', 'domain@example.com')
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_handleEvent_follows_search_after_cursor_and_emits_affiliates(self):
        with self.harness() as h:
            h.route(API + r'key=k&reverse=whois&email=domain%40example\.com$',
                    json=fixture_json('sfp_whoxy/reverse_whois_batch1.json'))
            h.route(API + r'key=k&reverse=whois&email=domain%40example\.com&search_after=' + CURSOR + '$',
                    json=fixture_json('sfp_whoxy/reverse_whois_batch2.json'))

            h.run('EMAILADDR', 'domain@example.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual(2, len(h.requests))
            for url in h.urls():
                self.assertNotIn('page=', url)
                self.assertNotIn('mode=', url)
            names = ['freewaremission.com', 'lakeexpo.com', 'jsblogstop.com', '722.email']
            self.assertEqual(names, h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual(names, h.data('AFFILIATE_DOMAIN_NAME'))
            self.assertEqual({'AFFILIATE_INTERNET_NAME', 'AFFILIATE_DOMAIN_NAME'}, h.types())

    def test_handleEvent_maxpages_caps_credit_use(self):
        with self.harness(maxpages=1) as h:
            h.route(API, json=fixture_json('sfp_whoxy/reverse_whois_batch1.json'))
            h.run('EMAILADDR', 'domain@example.com')
            self.assertEqual(1, len(h.requests))
            self.assertEqual(['freewaremission.com', 'lakeexpo.com', 'jsblogstop.com'], h.data('AFFILIATE_INTERNET_NAME'))

    def test_handleEvent_invalid_key_sets_errorState_and_stops(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_whoxy/invalid_api_key.json'))

            h.run('EMAILADDR', 'domain@example.com')
            h.run('EMAILADDR', 'other@example.com')

            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_http_errors_set_errorState(self):
        for code in ['401', '403', '429', '500']:
            with self.subTest(code=code):
                with self.harness() as h:
                    h.route(API, text='', code=int(code))
                    h.run('EMAILADDR', 'domain@example.com')
                    self.assertEqual([], h.emitted())
                    self.assertTrue(h.module.errorState)

    def test_handleEvent_bad_bodies_emit_nothing(self):
        for body in ['not json', '[]', '{"status": 1, "total_results": 0, "search_result": []}']:
            with self.subTest(body=body):
                with self.harness() as h:
                    h.route(API, text=body)
                    h.run('EMAILADDR', 'domain@example.com')
                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)
                    self.assertEqual(1, len(h.requests))

    def test_handleEvent_target_is_not_its_own_affiliate(self):
        with self.harness() as h:
            h.route(API, json={'status': 1, 'total_results': 2, 'search_result': [
                {'domain_name': 'example.com'}, {'domain_name': 'example.net'}]})
            h.run('EMAILADDR', 'domain@example.com')
            self.assertEqual(['example.net'], h.data('AFFILIATE_INTERNET_NAME'))

    def test_handleEvent_expired_cursor_keeps_earlier_batches(self):
        # The docs: "If the API reports an invalid or expired cursor, restart by omitting search_after";
        # restarting would pay for the same batches again, so the module stops instead.
        with self.harness() as h:
            h.route(API + r'key=k&reverse=whois&email=[^&]+$', json=fixture_json('sfp_whoxy/reverse_whois_batch1.json'))
            h.route(API + r'.*search_after=', json={'status': 0, 'status_reason': 'Invalid or expired search_after cursor'})

            h.run('EMAILADDR', 'domain@example.com')
            h.run('EMAILADDR', 'other@example.com')

            self.assertFalse(h.module.errorState)
            self.assertEqual(4, len(h.requests))
            self.assertEqual(['freewaremission.com', 'lakeexpo.com', 'jsblogstop.com'],
                             h.data('AFFILIATE_INTERNET_NAME')[:3])

    def test_handleEvent_other_error_on_a_later_batch_is_fatal(self):
        def reply(url, kwargs):
            if 'search_after=' in url:
                return response(json_body={'status': 0, 'status_reason': 'Insufficient API credits'})
            return response(json_body=fixture_json('sfp_whoxy/reverse_whois_batch1.json'))

        with self.harness() as h:
            h.route(API, reply)
            h.run('EMAILADDR', 'domain@example.com')
            h.run('EMAILADDR', 'other@example.com')
            self.assertTrue(h.module.errorState)
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_human_name_target_keeps_all_affiliates(self):
        # SpiderFootTarget.matches() is True for anything when the target is a HUMAN_NAME
        with ModuleHarness(sfp_whoxy, self.default_options,
                           opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k'},
                           target_value='James Simpson', target_type='HUMAN_NAME') as h:
            h.route(API, json={'status': 1, 'search_result': [{'domain_name': 'example.com'}, {'domain_name': 'example.net'}]})
            h.run('EMAILADDR', 'domain@example.com')
            self.assertEqual(['example.com', 'example.net'], h.data('AFFILIATE_INTERNET_NAME'))
