# Trumail joined Emailable: on 2026-11-29 api.trumail.io/v2/lookups/json only
# answers {"Message": "We're sorry, but Trumail has joined Emailable. ..."}, so
# the module now uses https://api.emailable.com/v1/verify.
#
# Fixtures (sfp_trumail/), taken on 2026-11-29:
#   verify.json - the /v1/verify response example from
#   https://emailable.com/docs/api/emails/
#   try_again.json - the HTTP 249 body documented on the same page.
#   invalid_key.json - the HTTP 403 body api.emailable.com returned to a live
#   probe with a bogus api_key.
import json

import unittest
from unittest import mock

from modules.sfp_trumail import sfp_trumail
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

OPTS = {'api_key': 'k', '_fetchtimeout': 5, '_useragent': 'SpiderFoot'}
VERIFY = fixture_json('sfp_trumail/verify.json')
URL = r'^https://api\.emailable\.com/v1/verify\?email=john\.smith%40gmail\.com$'


class TestModuleTrumail(unittest.TestCase):

    def test_opts(self):
        module = sfp_trumail()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_trumail()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_trumail()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_trumail()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        patcher = mock.patch('modules.sfp_trumail.time.sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, opts=None):
        return ModuleHarness(sfp_trumail, self.default_options, opts={**OPTS, **(opts or {})},
                             target_value='gmail.com', target_type='INTERNET_NAME')

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(opts={'api_key': ''}) as h:
            events = h.run('EMAILADDR', 'john.smith@gmail.com')
        self.assertEqual([], events)
        self.assertEqual([], h.requests)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_deliverable(self):
        with self.harness() as h:
            h.route(URL, json=VERIFY)
            events = h.run('EMAILADDR', 'john.smith@gmail.com')
        self.assertEqual([
            ('RAW_RIR_DATA', json.dumps(VERIFY)),
            ('EMAILADDR_DELIVERABLE', 'john.smith@gmail.com'),
        ], [(e.eventType, e.data) for e in events])
        self.assertEqual('Bearer k', h.requests[0]['headers']['Authorization'])
        self.assertNotIn('api_key', h.requests[0]['url'])

    def test_handleEvent_disposable_undeliverable(self):
        body = dict(VERIFY, disposable=True, state='undeliverable', reason='rejected_email')
        with self.harness() as h:
            h.route(URL, json=body)
            events = h.run('EMAILADDR', 'john.smith@gmail.com')
        self.assertEqual([
            ('RAW_RIR_DATA', json.dumps(body)),
            ('EMAILADDR_DISPOSABLE', 'john.smith@gmail.com'),
            ('EMAILADDR_UNDELIVERABLE', 'john.smith@gmail.com'),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_risky_not_disposable_emits_nothing(self):
        with self.harness() as h:
            h.route(URL, json=dict(VERIFY, state='risky'))
            events = h.run('EMAILADDR', 'john.smith@gmail.com')
        self.assertEqual([], events)

    def test_handleEvent_retries_on_249(self):
        with self.harness() as h:
            h.route(URL, json=fixture_json('sfp_trumail/try_again.json'), code=249, times=1)
            h.route(URL, json=VERIFY)
            events = h.run('EMAILADDR', 'john.smith@gmail.com')
        self.assertEqual(['john.smith@gmail.com'], h.data('EMAILADDR_DELIVERABLE'))
        self.assertEqual(2, len(h.requests))
        self.assertEqual(1, self.sleep.call_count)
        self.assertEqual(2, len(events))

    def test_handleEvent_gives_up_after_repeated_249(self):
        with self.harness() as h:
            h.route(URL, json=fixture_json('sfp_trumail/try_again.json'), code=249)
            events = h.run('EMAILADDR', 'john.smith@gmail.com')
        self.assertEqual([], events)
        self.assertEqual(sfp_trumail.retries + 1, len(h.requests))
        self.assertFalse(h.module.errorState)

    def test_handleEvent_invalid_key_sets_errorState(self):
        with self.harness() as h:
            errors = []
            h.module.error = errors.append
            h.route(r'api\.emailable\.com', json=fixture_json('sfp_trumail/invalid_key.json'), code=403)
            events = h.run('EMAILADDR', 'john.smith@gmail.com')
            h.run('EMAILADDR', 'jane@gmail.com')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(1, len(h.requests))
        self.assertIn('Invalid API key', errors[0])

    def test_handleEvent_failures_emit_nothing(self):
        cases = [
            ('server error', dict(text='', code=500)),
            ('rate limited', dict(json={'message': 'Rate Limit Exceeded'}, code=429)),
            ('malformed json', dict(text='<html>oops</html>')),
        ]
        for name, kwargs in cases:
            with self.subTest(case=name):
                with self.harness() as h:
                    h.module.error = lambda *a, **kw: None
                    h.route(r'api\.emailable\.com', **kwargs)
                    events = h.run('EMAILADDR', 'john.smith@gmail.com')
                self.assertEqual([], events)
                self.assertFalse(h.module.errorState)

    def test_handleEvent_skips_duplicates(self):
        with self.harness() as h:
            h.route(URL, json=VERIFY)
            h.run('EMAILADDR', 'john.smith@gmail.com')
            events = h.run('EMAILADDR', 'john.smith@gmail.com')
        self.assertEqual([], events)
        self.assertEqual(1, len(h.requests))
