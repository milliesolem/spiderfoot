# Fixtures (test/unit/modules/fixtures/sfp_stackoverflow/), captured 2026-11-29 from api.stackexchange.com/2.3:
#   excerpts_example.com.json  search/excerpts?q=example.com, trimmed to questions 23711363 and 985431
#                              (23711363's long body cut down around the e-mail address)
#   excerpts_dns.google.json   search/excerpts?q=dns.google, trimmed to answer 79444555 and question 71078740
#   questions_owners.json      questions/71078740;23711363;985431, answers_owners.json answers/79444555;
#                              owner names, ids, links and avatars replaced with placeholders
import unittest
from unittest import mock

from modules.sfp_stackoverflow import sfp_stackoverflow
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json


class TestModuleStackoverflow(unittest.TestCase):

    def test_opts(self):
        module = sfp_stackoverflow()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_stackoverflow()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_stackoverflow()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_stackoverflow()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        patcher = mock.patch('modules.sfp_stackoverflow.time.sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, target, **opts):
        return ModuleHarness(sfp_stackoverflow, self.default_options, opts=dict(self.default_options, **opts),
                             target_value=target, target_type='INTERNET_NAME')

    def test_emails_and_question_owners_are_extracted(self):
        with self.harness('example.com') as h:
            h.route(r'/2\.3/search/excerpts\?', json=fixture_json('sfp_stackoverflow/excerpts_example.com.json'))
            h.route(r'/2\.3/questions/', json=fixture_json('sfp_stackoverflow/questions_owners.json'))
            events = h.run('DOMAIN_NAME', 'example.com')

            self.assertEqual(['RAW_RIR_DATA', 'RAW_RIR_DATA', 'EMAILADDR', 'RAW_RIR_DATA'],
                             [e.eventType for e in events])
            self.assertTrue(events[0].data.startswith('<SFURL>https://stackoverflow.com/questions/23711363</SFURL>\n'))
            self.assertEqual(['bob@example.com'], h.data('EMAILADDR'))
            # A display name with a space is reported as a possible full name; the deleted
            # owner of 985431 is skipped; 192.0.2.1 in its excerpt is a documentation address.
            self.assertEqual('Possible full name: Example Dev', events[3].data)
            self.assertEqual([], h.data('AFFILIATE_IPADDR'))

            self.assertEqual(2, len(h.requests))
            self.assertIn('q=example.com', h.urls()[0])
            self.assertIn('site=stackoverflow', h.urls()[0])
            self.assertNotIn('key=', h.urls()[0])
            self.assertIn('/2.3/questions/985431;23711363?', h.urls()[1])

    def test_public_ips_and_answer_owners_are_extracted(self):
        with self.harness('dns.google') as h:
            h.route(r'/2\.3/search/excerpts\?', json=fixture_json('sfp_stackoverflow/excerpts_dns.google.json'))
            h.route(r'/2\.3/questions/71078740\?', json=fixture_json('sfp_stackoverflow/questions_owners.json'))
            h.route(r'/2\.3/answers/79444555\?', json=fixture_json('sfp_stackoverflow/answers_owners.json'))
            h.run('DOMAIN_NAME', 'dns.google')

            self.assertEqual(['1.0.0.1', '1.1.1.1', '149.112.112.112', '8.8.4.4', '8.8.8.8', '9.9.9.9'],
                             h.data('AFFILIATE_IPADDR'))
            self.assertEqual(['2001:4860:4860::8844', '2001:4860:4860::8888', '2606:4700:4700::1001',
                              '2606:4700:4700::1111', '2620:fe::9', '2620:fe::fe'],
                             h.data('AFFILIATE_IPV6_ADDRESS'))
            # 127.0.0.53 and 192.168.1.246 in the same posts are not public addresses.
            self.assertEqual(['example_packets', 'resolver-fan'], h.data('USERNAME'))
            self.assertEqual([], h.data('EMAILADDR') + h.data('AFFILIATE_EMAILADDR'))

    def test_affiliate_email_for_other_domains(self):
        item = {'question_id': 1, 'item_type': 'question', 'title': 't',
                'body': 'Contact admin@spiderfoot.net or someone@other.example', 'excerpt': ''}
        with self.harness('spiderfoot.net') as h:
            h.route(r'/search/excerpts', json={'items': [item]})
            h.route(r'/questions/', json={'items': []})
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(['admin@spiderfoot.net'], h.data('EMAILADDR'))
            self.assertEqual(['someone@other.example'], h.data('AFFILIATE_EMAILADDR'))

    def test_api_key_is_sent_when_set(self):
        with self.harness('example.com', api_key='abc123') as h:
            h.route(r'/search/excerpts', json={'items': [], 'has_more': False, 'quota_max': 10000, 'quota_remaining': 9999})
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertIn('key=abc123', h.urls()[0])
            self.assertEqual(1, len(h.requests))

    def test_invalid_key_sets_errorState(self):
        error = {'error_id': 400, 'error_message': "`key` doesn't match a known application", 'error_name': 'bad_parameter'}
        with self.harness('example.com', api_key='wrong') as h:
            h.route(r'/search/excerpts', json=error, code=400)
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.org'))
            self.assertEqual(1, len(h.requests))

    def test_throttle_violation_sets_errorState(self):
        error = {'error_id': 502, 'error_message': 'too many requests from this IP, more requests available in 3600 seconds',
                 'error_name': 'throttle_violation'}
        with self.harness('example.com') as h:
            h.route(r'/search/excerpts', json=error, code=400)
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertTrue(h.module.errorState)

    def test_backoff_is_honoured(self):
        with self.harness('example.com') as h:
            h.route(r'/search/excerpts', json={'items': [], 'backoff': 10})
            h.run('DOMAIN_NAME', 'example.com')
            self.sleep.assert_any_call(10)

    def test_malformed_json_and_no_response_emit_nothing(self):
        with self.harness('example.com') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.org'))
            h.route(r'/search/excerpts', text='{"items": [', code=200)
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertTrue(h.module.errorState)

    def test_transient_html_error_page_does_not_disable_module(self):
        with self.harness('example.com') as h:
            h.route(r'/search/excerpts', text='<html><body>503 Service Unavailable</body></html>', code=503, times=1)
            h.route(r'/search/excerpts', json=fixture_json('sfp_stackoverflow/excerpts_example.com.json'))
            h.route(r'/2\.3/questions/', json=fixture_json('sfp_stackoverflow/questions_owners.json'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertFalse(h.module.errorState)
            h.run('DOMAIN_NAME', 'example.org')
            self.assertEqual(['bob@example.com'], h.data('EMAILADDR'))
