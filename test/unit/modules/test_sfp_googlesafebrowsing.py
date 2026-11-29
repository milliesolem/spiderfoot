# Fixtures (sfp_googlesafebrowsing/), taken 2026-11-29:
#   matches_docs_example.json  - example response of threatMatches:find,
#                                https://developers.google.com/safe-browsing/v4/lookup-api
#   error_400_invalid_key.json - real reply of threatMatches:find?key=<invalid> (HTTP 400,
#                                status INVALID_ARGUMENT, reason API_KEY_INVALID).
import json

import unittest

from modules.sfp_googlesafebrowsing import sfp_googlesafebrowsing
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

URL = r'^https://safebrowsing\.googleapis\.com/v4/threatMatches:find\?key=k3y$'


class TestModuleGoogleSafebrowsing(unittest.TestCase):

    def test_opts(self):
        module = sfp_googlesafebrowsing()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_googlesafebrowsing()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_googlesafebrowsing()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_googlesafebrowsing()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_googlesafebrowsing()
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
        return ModuleHarness(sfp_googlesafebrowsing, self.default_options,
                             opts={**self.default_options, 'api_key': 'k3y', **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_match_should_emit_malicious_and_raw(self):
        with self.harness() as h:
            h.route(URL, json=fixture_json('sfp_googlesafebrowsing/matches_docs_example.json'), method='POST')
            h.run('INTERNET_NAME', 'www.urltocheck1.org')

            self.assertEqual(['Google SafeBrowsing [www.urltocheck1.org]'], h.data('MALICIOUS_INTERNET_NAME'))
            self.assertEqual(fixture_json('sfp_googlesafebrowsing/matches_docs_example.json'),
                             json.loads(h.data('RAW_RIR_DATA')[0]))

            body = json.loads(h.requests[0]['postData'])
            self.assertEqual([{'url': 'www.urltocheck1.org'}], body['threatInfo']['threatEntries'])
            self.assertEqual(['ANY_PLATFORM'], body['threatInfo']['platformTypes'])
            self.assertEqual(['URL'], body['threatInfo']['threatEntryTypes'])
            self.assertNotIn('THREAT_TYPE_UNSPECIFIED', body['threatInfo']['threatTypes'])
            self.assertIn('SOCIAL_ENGINEERING', body['threatInfo']['threatTypes'])

    def test_handleEvent_event_types_map_to_malicious_types(self):
        cases = {
            'IP_ADDRESS': 'MALICIOUS_IPADDR',
            'AFFILIATE_IPADDR': 'MALICIOUS_AFFILIATE_IPADDR',
            'AFFILIATE_INTERNET_NAME': 'MALICIOUS_AFFILIATE_INTERNET_NAME',
            'CO_HOSTED_SITE': 'MALICIOUS_COHOST',
        }
        for i, (event_type, malicious_type) in enumerate(cases.items()):
            with self.subTest(event_type=event_type), self.harness() as h:
                h.route(URL, json=fixture_json('sfp_googlesafebrowsing/matches_docs_example.json'), method='POST')
                data = f'192.0.2.{i}' if 'IPADDR' in event_type else f'host{i}.example.com'
                h.run(event_type, data)
                self.assertEqual([f'Google SafeBrowsing [{data}]'], h.data(malicious_type))

    def test_handleEvent_no_match_should_emit_nothing(self):
        with self.harness() as h:
            h.route(URL, json={}, method='POST')
            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_empty_body_should_emit_nothing(self):
        with self.harness() as h:
            h.route(URL, text=None, method='POST')
            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))

    def test_handleEvent_invalid_key_should_set_errorState(self):
        with self.harness() as h:
            h.route(URL, code=400, text=fixture_text('sfp_googlesafebrowsing/error_400_invalid_key.json'), method='POST')
            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('INTERNET_NAME', 'api.spiderfoot.net'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_other_bad_request_is_not_fatal(self):
        bad = {'error': {'code': 400, 'message': 'Invalid value at threat_info.threat_entries[0].url', 'status': 'INVALID_ARGUMENT'}}
        with self.harness() as h:
            h.route(URL, code=400, json=bad, method='POST', times=1)
            h.route(URL, json=fixture_json('sfp_googlesafebrowsing/matches_docs_example.json'), method='POST')
            self.assertEqual([], h.run('INTERNET_NAME', 'bad\u0000name.spiderfoot.net'))
            self.assertFalse(h.module.errorState)
            h.run('INTERNET_NAME', 'www.urltocheck1.org')
            self.assertEqual(['Google SafeBrowsing [www.urltocheck1.org]'], h.data('MALICIOUS_INTERNET_NAME'))

    def test_handleEvent_rate_limit_should_set_errorState(self):
        with self.harness() as h:
            h.route(URL, code=429, json={'error': {'code': 429, 'message': 'Quota exceeded'}}, method='POST')
            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_without_api_key_should_not_query(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
