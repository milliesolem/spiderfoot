# Fixtures (sfp_cleantalk/):
#   responses.json - spam_check response examples from the official API
#   documentation, https://cleantalk.org/help/api-spam-check (fetched
#   2026-11-29), re-keyed to documentation addresses; "unknown_key" is the
#   body api.cleantalk.org really returned (HTTP 501) without a valid key on
#   2026-11-29. The FireHOL cleantalk_7d.ipset mirror the module used before
#   stopped updating on 2025-07-24, so the module now uses this API.
import json
import urllib.parse
from unittest import mock

import unittest

from modules.sfp_cleantalk import sfp_cleantalk
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, response

RESPONSES = fixture_json('sfp_cleantalk/responses.json')
OPTS = {'api_key': 'k', '_fetchtimeout': 5, '_useragent': 'SpiderFoot'}
API = r'^https://api\.cleantalk\.org/\?method_name=spam_check&auth_key=k'


class TestModuleCleantalk(unittest.TestCase):

    def setUp(self):
        # The module waits between retries; record the waits instead.
        patcher = mock.patch('modules.sfp_cleantalk.time.sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def test_opts(self):
        module = sfp_cleantalk()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_cleantalk()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_cleantalk()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_cleantalk()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_makes_no_request_and_sets_errorState(self):
        with ModuleHarness(sfp_cleantalk, self.default_options, opts={**OPTS, 'api_key': ''}) as h:
            events = h.run('IP_ADDRESS', '198.51.100.7')
        self.assertEqual([], events)
        self.assertEqual([], h.requests)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_listed_ip(self):
        with ModuleHarness(sfp_cleantalk, self.default_options, opts=OPTS) as h:
            h.route(API + r'&ip=198\.51\.100\.7$', json=RESPONSES['single_ip_listed'], method='GET')
            events = h.run('IP_ADDRESS', '198.51.100.7')
        text = ("CleanTalk Spam List [198.51.100.7] (reported by 13627 sites, last seen 2019-09-25 15:33:00)\n"
                "<SFURL>https://cleantalk.org/blacklists/198.51.100.7</SFURL>")
        self.assertEqual([
            ('BLACKLISTED_IPADDR', text),
            ('MALICIOUS_IPADDR', text),
        ], [(e.eventType, e.data) for e in events])
        self.assertEqual([], h.unmatched)

    def test_handleEvent_listed_email(self):
        with ModuleHarness(sfp_cleantalk, self.default_options, opts=OPTS) as h:
            h.route(API + r'&email=stop_email%40example\.com$', json=RESPONSES['email_listed'])
            events = h.run('EMAILADDR', 'stop_email@example.com')
        self.assertEqual([
            ('MALICIOUS_EMAILADDR', "CleanTalk Spam List [stop_email@example.com] (reported by 3 sites, last seen 2021-01-15 03:01:02)\n"
                                    "<SFURL>https://cleantalk.org/blacklists/stop_email%40example.com</SFURL>"),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_clean_ip_emits_nothing(self):
        with ModuleHarness(sfp_cleantalk, self.default_options, opts=OPTS) as h:
            h.route(API + r'&ip=127\.0\.0\.1$', json=RESPONSES['single_ip_clean'])
            events = h.run('AFFILIATE_IPADDR', '127.0.0.1')
        self.assertEqual([], events)
        self.assertFalse(h.module.errorState)

    def test_handleEvent_netblock_is_checked_in_one_post(self):
        posted = []

        def answer(url, kwargs):
            posted.append(urllib.parse.parse_qs(kwargs['postData'])['data'][0].split(','))
            body = {'data': {ip: {'appears': 0} for ip in posted[-1]}}
            body['data']['10.0.0.2'] = {'appears': '1', 'frequency': '5', 'updated': '2026-11-28 10:00:00'}
            body['data']['10.0.0.3'] = RESPONSES['record_error']['data']['10.0.0.3']
            return response(json.dumps(body))

        with ModuleHarness(sfp_cleantalk, self.default_options, opts=OPTS) as h:
            h.route(API + r'$', answer, method='POST')
            events = h.run('NETBLOCK_OWNER', '10.0.0.0/30')
        self.assertEqual([['10.0.0.0', '10.0.0.1', '10.0.0.2', '10.0.0.3']], posted)
        self.assertEqual({'Content-Type': 'application/x-www-form-urlencoded'}, h.requests[0]['headers'])
        text = ("CleanTalk Spam List [10.0.0.2] (reported by 5 sites, last seen 2026-11-28 10:00:00)\n"
                "<SFURL>https://cleantalk.org/blacklists/10.0.0.2</SFURL>")
        self.assertEqual([
            ('BLACKLISTED_NETBLOCK', text),
            ('MALICIOUS_NETBLOCK', text),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_netblock_larger_than_maxnetblock_is_skipped(self):
        with ModuleHarness(sfp_cleantalk, self.default_options, opts={**OPTS, 'maxnetblock': 30}) as h:
            events = h.run('NETBLOCK_OWNER', '10.0.0.0/24')
        self.assertEqual([], events)
        self.assertEqual([], h.requests)

    def test_handleEvent_subnet_uses_documented_multi_record_response(self):
        with ModuleHarness(sfp_cleantalk, self.default_options, opts={**OPTS, 'maxsubnet': 30}) as h:
            h.route(API + r'$', json=RESPONSES['multi'], method='POST')
            events = h.run('NETBLOCK_MEMBER', '10.0.0.0/30')
        self.assertEqual([], events)
        self.assertFalse(h.module.errorState)

    def test_handleEvent_unknown_key_sets_errorState(self):
        with ModuleHarness(sfp_cleantalk, self.default_options, opts=OPTS) as h:
            h.route(r'api\.cleantalk\.org', text=RESPONSES['unknown_key'], code=501)
            errors = []
            h.module.error = errors.append
            events = h.run('IP_ADDRESS', '198.51.100.7')
            h.run('IP_ADDRESS', '198.51.100.8')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(1, len(h.requests))
        self.assertIn('Unknown access key', errors[0])

    def test_handleEvent_calls_limit_sets_errorState(self):
        with ModuleHarness(sfp_cleantalk, self.default_options, opts=OPTS) as h:
            h.route(r'api\.cleantalk\.org', json=RESPONSES['calls_limit'])
            events = h.run('IP_ADDRESS', '198.51.100.7')
            h.run('IP_ADDRESS', '198.51.100.8')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        # The limit window (100 calls per 60 s) is waited out once before giving up.
        self.assertEqual(2, len(h.requests))
        self.sleep.assert_called_once_with(60)

    def test_handleEvent_calls_limit_is_waited_out_once(self):
        with ModuleHarness(sfp_cleantalk, self.default_options, opts=OPTS) as h:
            h.route(r'api\.cleantalk\.org', json=RESPONSES['calls_limit'], times=1)
            h.route(API + r'&ip=198\.51\.100\.7$', json=RESPONSES['single_ip_listed'])
            events = h.run('IP_ADDRESS', '198.51.100.7')
        self.assertEqual(['BLACKLISTED_IPADDR', 'MALICIOUS_IPADDR'], [e.eventType for e in events])
        self.assertFalse(h.module.errorState)
        self.assertEqual(2, len(h.requests))

    def test_handleEvent_in_progress_is_retried_then_skipped(self):
        with ModuleHarness(sfp_cleantalk, self.default_options, opts=OPTS) as h:
            h.route(r'api\.cleantalk\.org', json=RESPONSES['in_progress'])
            events = h.run('IP_ADDRESS', '198.51.100.7')
        self.assertEqual([], events)
        self.assertFalse(h.module.errorState)
        self.assertEqual(1 + sfp_cleantalk.progressRetries, len(h.requests))

    def test_handleEvent_netblock_in_progress_answer_is_retried(self):
        # The documentation says a large batch may be checked in parts: the
        # first call answers "In progress" and the next identical call the rest.
        def answer(url, kwargs):
            records = urllib.parse.parse_qs(kwargs['postData'])['data'][0].split(',')
            body = {'data': {ip: {'appears': 0} for ip in records}}
            body['data']['10.0.0.1'] = {'appears': 1, 'frequency': 2, 'updated': '2026-11-27 08:00:00'}
            return response(json.dumps(body))

        with ModuleHarness(sfp_cleantalk, self.default_options, opts=OPTS) as h:
            h.route(API + r'$', json=RESPONSES['in_progress'], method='POST', times=1)
            h.route(API + r'$', answer, method='POST')
            events = h.run('NETBLOCK_MEMBER', '10.0.0.0/30')
        self.assertEqual(['BLACKLISTED_SUBNET', 'MALICIOUS_SUBNET'], [e.eventType for e in events])
        self.assertIn('[10.0.0.1]', events[0].data)
        self.assertEqual(2, len(h.requests))
        self.assertEqual(h.requests[0]['postData'], h.requests[1]['postData'])

    def test_handleEvent_malformed_responses_emit_nothing(self):
        for body in ['not json', '', None, '[]', '{"data": []}']:
            with self.subTest(body=body):
                with ModuleHarness(sfp_cleantalk, self.default_options, opts=OPTS) as h:
                    h.route(r'api\.cleantalk\.org', text=body)
                    events = h.run('IP_ADDRESS', '198.51.100.7')
                self.assertEqual([], events)
                self.assertFalse(h.module.errorState)
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_unreachable_api_does_not_set_errorState(self):
        with ModuleHarness(sfp_cleantalk, self.default_options, opts=OPTS) as h:
            events = h.run('IP_ADDRESS', '198.51.100.7')
        self.assertEqual([], events)
        self.assertFalse(h.module.errorState)
        self.assertEqual(1, len(h.unmatched))

    def test_handleEvent_http_error_page_sets_errorState(self):
        with ModuleHarness(sfp_cleantalk, self.default_options, opts=OPTS) as h:
            h.route(r'api\.cleantalk\.org', text='<html><body>502 Bad Gateway</body></html>', code=502)
            events = h.run('IP_ADDRESS', '198.51.100.7')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_single_record_keyed_in_other_notation(self):
        body = {'data': {'2001:db8::7': dict(RESPONSES['single_ip_listed']['data']['198.51.100.7'])}}
        with ModuleHarness(sfp_cleantalk, self.default_options, opts=OPTS) as h:
            h.route(API + r'&ip=2001%3ADB8%3A%3A7$', json=body)
            events = h.run('IPV6_ADDRESS', '2001:DB8::7')
        self.assertEqual(['BLACKLISTED_IPADDR', 'MALICIOUS_IPADDR'], [e.eventType for e in events])
        self.assertIn('[2001:DB8::7]', events[0].data)

    def test_handleEvent_http_error_without_json_sets_errorState(self):
        with ModuleHarness(sfp_cleantalk, self.default_options, opts=OPTS) as h:
            h.route(r'api\.cleantalk\.org', text='{}', code=502)
            events = h.run('IP_ADDRESS', '198.51.100.7')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
