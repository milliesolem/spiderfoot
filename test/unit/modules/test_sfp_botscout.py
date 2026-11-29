# Fixtures (sfp_botscout/):
#   responses.json - bodies https://botscout.com/test/ returned on 2026-11-29
#   (HTTP 200, text/html): "Y|IP|7" for 8.8.8.8, "N|IP|0" for 192.0.2.1,
#   "Y|MAIL|864" for test@example.com, "N|MAIL|0" for postmaster@spiderfoot.net
#   and the "! Sorry, ..." error for an invalid key.
import unittest

from modules.sfp_botscout import sfp_botscout
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

RESPONSES = fixture_json('sfp_botscout/responses.json')
OPTS = {'_fetchtimeout': 5, '_useragent': 'SpiderFoot'}


class TestModuleBotscout(unittest.TestCase):

    def test_opts(self):
        module = sfp_botscout()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_botscout()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_botscout()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_botscout()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_botscout()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["401", "402", "403", "429", "500", "502", "503"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_botscout()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def harness(self, opts=None):
        h = ModuleHarness(sfp_botscout, self.default_options, opts={**OPTS, **(opts or {})})
        h.route(r'botscout\.com/test/\?ip=8\.8\.8\.8&key=$', text=RESPONSES['ip=8.8.8.8'])
        h.route(r'botscout\.com/test/\?ip=192\.0\.2\.1&key=$', text=RESPONSES['ip=192.0.2.1'])
        h.route(r'botscout\.com/test/\?mail=test%40example\.com&key=$', text=RESPONSES['mail=test@example.com'])
        h.route(r'botscout\.com/test/\?mail=postmaster%40spiderfoot\.net&key=$', text=RESPONSES['mail=postmaster@spiderfoot.net'])
        h.route(r'botscout\.com/test/\?.*&key=invalidkey123$', text=RESPONSES['ip=8.8.8.8&key=invalidkey123'])
        return h

    def test_handleEvent_listed_ip(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '8.8.8.8')
        text = "BotScout [8.8.8.8]\n<SFURL>https://botscout.com/ipcheck.htm?ip=8.8.8.8</SFURL>"
        self.assertEqual([
            ('MALICIOUS_IPADDR', text),
            ('BLACKLISTED_IPADDR', text),
        ], [(e.eventType, e.data) for e in events])
        self.assertEqual([], h.unmatched)

    def test_handleEvent_listed_email(self):
        with self.harness() as h:
            events = h.run('EMAILADDR', 'test@example.com')
        self.assertEqual([
            ('MALICIOUS_EMAILADDR', "BotScout [test@example.com]\n<SFURL>https://botscout.com/search.htm?sterm=test@example.com&stype=q</SFURL>"),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_not_listed_emits_nothing(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '192.0.2.1')
            events += h.run('EMAILADDR', 'postmaster@spiderfoot.net')
        self.assertEqual([], events)
        self.assertEqual(2, len(h.requests))
        self.assertFalse(h.module.errorState)

    def test_handleEvent_invalid_key_sets_errorState(self):
        with self.harness(opts={'api_key': 'invalidkey123'}) as h:
            errors = []
            h.module.error = errors.append
            events = h.run('IP_ADDRESS', '8.8.8.8')
            h.run('IP_ADDRESS', '192.0.2.1')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(1, len(h.requests))
        self.assertIn("doesn't appear to be a valid API key", errors[0])

    def test_handleEvent_unexpected_body_emits_nothing(self):
        with ModuleHarness(sfp_botscout, self.default_options, opts=OPTS) as h:
            h.route(r'botscout\.com/test/', text='<html>maintenance</html>')
            events = h.run('IP_ADDRESS', '8.8.8.8')
        self.assertEqual([], events)
        self.assertFalse(h.module.errorState)

    def test_handleEvent_http_error_sets_errorState(self):
        with ModuleHarness(sfp_botscout, self.default_options, opts=OPTS) as h:
            h.route(r'botscout\.com/test/', text='', code=503)
            events = h.run('IP_ADDRESS', '8.8.8.8')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_invalid_ip_makes_no_request(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', 'not-an-ip')
        self.assertEqual([], events)
        self.assertEqual([], h.requests)
