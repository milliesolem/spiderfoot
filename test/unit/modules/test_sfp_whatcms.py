# Fixtures (test/unit/modules/fixtures/sfp_whatcms/), read 2026-11-29:
#   tech_blog.mozilla.org.json  the Technology Detection "Result JSON" example of the official docs
#                               (https://whatcms.org/Documentation), social list trimmed to one entry
#   invalid_api_key.json        real HTTP 200 body of https://whatcms.org/API/Tech?key=invalid&url=spiderfoot.net,
#                               captured 2026-11-29
#   not_detected.json           the same shape with result code 201 ("CMS/Host/Theme not detected") from the
#                               docs' Result Codes table
import unittest

from modules.sfp_whatcms import sfp_whatcms
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text, response

API = r'^https://whatcms\.org/API/Tech\?key=k&url='


class TestModuleWhatCMS(unittest.TestCase):

    def test_opts(self):
        module = sfp_whatcms()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_whatcms()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_whatcms()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_whatcms()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_whatcms()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["401", "402", "403", "429", "500", "502", "503"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_whatcms()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_whatcms()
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
        return ModuleHarness(sfp_whatcms, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', 'delay': 0, **opts},
                             target_value='blog.mozilla.org', target_type='INTERNET_NAME')

    def test_handleEvent_no_api_key_makes_no_request(self):
        with ModuleHarness(sfp_whatcms, self.default_options, opts={**self.default_options, 'delay': 0}) as h:
            h.run('DOMAIN_NAME', 'blog.mozilla.org')
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_handleEvent_domain_emits_technologies_with_versions(self):
        with self.harness() as h:
            h.route(API + r'blog\.mozilla\.org$', json=fixture_json('sfp_whatcms/tech_blog.mozilla.org.json'))

            h.run('DOMAIN_NAME', 'blog.mozilla.org')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['RAW_RIR_DATA', 'WEBSERVER_TECHNOLOGY', 'WEBSERVER_TECHNOLOGY',
                              'WEBSERVER_TECHNOLOGY', 'WEBSERVER_TECHNOLOGY'], [e.eventType for e in h.emitted()])
            self.assertEqual(['WordPress 5.7.2', 'PHP', 'MySQL', 'Nginx'], h.data('WEBSERVER_TECHNOLOGY'))
            self.assertIn("'name': 'WordPress'", h.data('RAW_RIR_DATA')[0])

    def test_handleEvent_not_detected_is_not_fatal(self):
        with self.harness() as h:
            h.route(API + r'spiderfoot\.net$', text=fixture_text('sfp_whatcms/not_detected.json'))
            h.route(API + r'blog\.mozilla\.org$', json=fixture_json('sfp_whatcms/tech_blog.mozilla.org.json'))

            h.run('DOMAIN_NAME', 'spiderfoot.net')
            h.run('DOMAIN_NAME', 'blog.mozilla.org')

            self.assertFalse(h.module.errorState)
            self.assertEqual(2, len(h.requests))
            self.assertEqual(4, len(h.data('WEBSERVER_TECHNOLOGY')))

    def test_handleEvent_invalid_key_sets_errorState_and_stops(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_whatcms/invalid_api_key.json'))
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            h.run('DOMAIN_NAME', 'blog.mozilla.org')
            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_parseApiResponse_result_codes(self):
        sf = SpiderFoot(self.default_options)
        fatal = ['0', '100', '101', '102', '120', '121', '123', '124', '125']
        nonfatal = ['111', '113', '201', '202', '203', '204']
        for code in fatal + nonfatal:
            with self.subTest(code=code):
                module = sfp_whatcms()
                module.setup(sf, dict())
                body = response(json_body={'result': {'code': int(code), 'msg': 'x'}, 'results': []})
                self.assertIsNone(module.parseApiResponse(body))
                self.assertEqual(code in fatal, module.errorState)

    def test_handleEvent_bad_bodies_emit_nothing(self):
        for body in ['not json', '[]', '{"results": []}', '{"result": {"code": 200, "msg": "Success"}, "results": []}']:
            with self.subTest(body=body):
                with self.harness() as h:
                    h.route(API, text=body)
                    h.run('DOMAIN_NAME', 'blog.mozilla.org')
                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)
