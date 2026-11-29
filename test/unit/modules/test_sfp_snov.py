# Fixtures (sfp_snov/), taken on 2026-11-29:
#   access_token.json, domain_emails_start.json, domain_emails_result.json -
#   the response examples in https://snov.io/api for "Authentication",
#   "Domain emails (requesting results)" and "Domain emails (getting results)".
#   unauthorized.json / unauthenticated.json - the HTTP 401 bodies
#   api.snov.io returned to live probes of /v1/oauth/access_token with bogus
#   credentials and of /v2/domain-search/domain-emails/start with a bogus token.
import urllib.parse

import unittest
from unittest import mock

from modules.sfp_snov import sfp_snov
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

OPTS = {
    'api_key_client_id': 'id',
    'api_key_client_secret': 'secret',
    '_useragent': 'SpiderFoot',
    '_fetchtimeout': 5,
    '_genericusers': 'admin,info,postmaster',
}
TOKEN = fixture_json('sfp_snov/access_token.json')
START = fixture_json('sfp_snov/domain_emails_start.json')
RESULT = fixture_json('sfp_snov/domain_emails_result.json')
TASK = START['meta']['task_hash']
NEXT = RESULT['meta']['next']


class TestModuleSnov(unittest.TestCase):

    def test_opts(self):
        module = sfp_snov()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_snov()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_snov()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_snov()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_snov()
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

    def setUp(self):
        patcher = mock.patch('modules.sfp_snov.time.sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, opts=None):
        h = ModuleHarness(sfp_snov, self.default_options, opts={**OPTS, **(opts or {})},
                          target_value='snov.io', target_type='INTERNET_NAME')
        h.route(r'^https://api\.snov\.io/v1/oauth/access_token$', json=TOKEN, method='POST')
        return h

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(opts={'api_key_client_secret': ''}) as h:
            events = h.run('DOMAIN_NAME', 'snov.io')
        self.assertEqual([], events)
        self.assertEqual([], h.requests)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_domain_emails(self):
        last = dict(RESULT, meta=dict(RESULT['meta'], next=''), data=[{'email': 'help@snov.io'}, {'email': 'jobs@snov.io'}])
        with self.harness() as h:
            h.route(r'^https://api\.snov\.io/v2/domain-search/domain-emails/start$', json=START, method='POST')
            h.route(rf'^https://api\.snov\.io/v2/domain-search/domain-emails/result/{TASK}$', json=RESULT, method='GET', times=1)
            h.route(rf'^https://api\.snov\.io/v2/domain-search/domain-emails/result/{TASK}$', json=last, method='GET')
            events = h.run('DOMAIN_NAME', 'snov.io')

        self.assertEqual([
            'RAW_RIR_DATA', 'EMAILADDR_GENERIC', 'EMAILADDR', 'RAW_RIR_DATA', 'EMAILADDR',
        ], [e.eventType for e in events])
        self.assertEqual(['admin@snov.io'], h.data('EMAILADDR_GENERIC'))
        self.assertEqual(['help@snov.io', 'jobs@snov.io'], h.data('EMAILADDR'))

        token_req, start1, result1, start2, result2 = h.requests
        self.assertEqual({'grant_type': ['client_credentials'], 'client_id': ['id'], 'client_secret': ['secret']},
                         urllib.parse.parse_qs(token_req['postData']))
        self.assertEqual({'domain': ['snov.io']}, urllib.parse.parse_qs(start1['postData']))
        self.assertEqual(f"Bearer {TOKEN['access_token']}", start1['headers']['Authorization'])
        self.assertEqual(f"Bearer {TOKEN['access_token']}", result1['headers']['Authorization'])
        self.assertEqual({'domain': ['snov.io'], 'next': [NEXT]}, urllib.parse.parse_qs(start2['postData']))
        self.assertEqual([], h.unmatched)

    def test_handleEvent_waits_for_task_in_progress(self):
        pending = {'data': [], 'meta': RESULT['meta'], 'status': 'in progress'}
        done = dict(RESULT, meta=dict(RESULT['meta'], next=''))
        with self.harness() as h:
            h.route(r'domain-emails/start$', json=START, method='POST')
            h.route(r'domain-emails/result/', json=pending, times=2)
            h.route(r'domain-emails/result/', json=done)
            events = h.run('DOMAIN_NAME', 'snov.io')
        self.assertEqual(['help@snov.io'], h.data('EMAILADDR'))
        self.assertEqual(3, len([u for u in h.urls() if '/result/' in u]))
        self.assertEqual(2, self.sleep.call_count)
        self.assertEqual(3, len(events))

    def test_handleEvent_task_never_completes_emits_nothing(self):
        pending = {'data': [], 'meta': RESULT['meta'], 'status': 'in progress'}
        with self.harness() as h:
            h.route(r'domain-emails/start$', json=START, method='POST')
            h.route(r'domain-emails/result/', json=pending)
            events = h.run('DOMAIN_NAME', 'snov.io')
        self.assertEqual([], events)
        self.assertEqual(sfp_snov.pollAttempts, len([u for u in h.urls() if '/result/' in u]))
        self.assertFalse(h.module.errorState)

    def test_handleEvent_max_pages(self):
        with self.harness(opts={'max_pages': 1}) as h:
            h.route(r'domain-emails/start$', json=START, method='POST')
            h.route(r'domain-emails/result/', json=RESULT)
            h.run('DOMAIN_NAME', 'snov.io')
        self.assertEqual(1, len([u for u in h.urls() if u.endswith('/start')]))

    def test_handleEvent_token_reused_across_events(self):
        empty = dict(RESULT, data=[], meta=dict(RESULT['meta'], next=''))
        with self.harness() as h:
            h.route(r'domain-emails/start$', json=START, method='POST')
            h.route(r'domain-emails/result/', json=empty)
            h.run('DOMAIN_NAME', 'snov.io')
            events = h.run('INTERNET_NAME', 'www.snov.io')
        self.assertEqual([], events)
        self.assertEqual(1, len([u for u in h.urls() if 'access_token' in u]))

    def test_handleEvent_bad_credentials_set_errorState(self):
        with ModuleHarness(sfp_snov, self.default_options, opts=OPTS, target_value='snov.io', target_type='INTERNET_NAME') as h:
            h.module.error = lambda *a, **kw: None
            h.route(r'access_token', json=fixture_json('sfp_snov/unauthorized.json'), code=401)
            events = h.run('DOMAIN_NAME', 'snov.io')
            h.run('DOMAIN_NAME', 'example.com')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(1, len(h.requests))

    def test_handleEvent_rejected_token_sets_errorState(self):
        with self.harness() as h:
            h.module.error = lambda *a, **kw: None
            h.route(r'domain-emails/start$', json=fixture_json('sfp_snov/unauthenticated.json'), code=401)
            events = h.run('DOMAIN_NAME', 'snov.io')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_failures_emit_nothing(self):
        cases = [
            ('server error', dict(text='', code=500)),
            ('malformed json', dict(text='<html>oops</html>')),
            ('no task hash', dict(json={'data': [], 'meta': {}})),
        ]
        for name, kwargs in cases:
            with self.subTest(case=name):
                with self.harness() as h:
                    h.module.error = lambda *a, **kw: None
                    h.route(r'domain-emails/start$', **kwargs)
                    events = h.run('DOMAIN_NAME', 'snov.io')
                self.assertEqual([], events)
                self.assertFalse(h.module.errorState)
                self.assertEqual([], [u for u in h.urls() if '/result/' in u])
