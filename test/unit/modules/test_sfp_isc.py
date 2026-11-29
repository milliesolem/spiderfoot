# Fixtures (test/unit/modules/fixtures/sfp_isc/), captured 2026-11-29 from https://isc.sans.edu/api/ip/<ip>?json:
#   ip_8.8.8.8.json                   real reply for 8.8.8.8: counters null, comment + threat feeds only
#   ip_185.94.111.1_no_reports.json   real reply for a scanner listed in /api/sources/attacks: counters still null
#   ip_ipv6_placeholder.json          real reply for 2606:4700:4700::1111: "number": false with site-wide totals
#                                     (ISC does not support IPv6; every IPv6 query returns this record)
#   ip_bad_address.json               real reply for /api/ip/notanip
#   ip_documented_attacker.json       the /api/ip example from https://isc.sans.edu/api/ (1.85.2.119, count 9843,
#                                     attacks 34) in the JSON layout seen live; no IPv4 had populated counters
#                                     on the day of capture, so the documented example backs the positive path
#   properbots.txt                    real body of https://isc.sans.edu/properbots.html, where ISC redirected
#                                     SpiderFoot's stock Firefox 62 User-Agent on 2026-11-29
import unittest
from unittest import mock

from modules.sfp_isc import sfp_isc
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://isc\.sans\.edu/api/ip/{}\?json$'


class TestModuleisc(unittest.TestCase):

    def test_opts(self):
        module = sfp_isc()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_isc()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_isc()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_isc()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        sleep = mock.patch('modules.sfp_isc.time.sleep')
        self.sleep = sleep.start()
        self.addCleanup(sleep.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_isc, self.default_options, opts={**self.default_options, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_reported_ip_emits_malicious_and_blacklisted(self):
        with self.harness() as h:
            h.route(API.format(r'1\.85\.2\.119'), text=fixture_text('sfp_isc/ip_documented_attacker.json'))
            events = h.run('IP_ADDRESS', '1.85.2.119')

            text = 'Internet Storm Center [1.85.2.119]\n<SFURL>https://isc.sans.edu/ipinfo/1.85.2.119</SFURL>'
            self.assertEqual([('MALICIOUS_IPADDR', text), ('BLACKLISTED_IPADDR', text)],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual('1.85.2.119', events[0].sourceEvent.data)
            self.assertEqual(['https://isc.sans.edu/api/ip/1.85.2.119?json'], h.urls())

    def test_handleEvent_reported_affiliate(self):
        with self.harness() as h:
            h.route(API.format(r'1\.85\.2\.119'), text=fixture_text('sfp_isc/ip_documented_attacker.json'))
            events = h.run('AFFILIATE_IPADDR', '1.85.2.119')

            self.assertEqual(['MALICIOUS_AFFILIATE_IPADDR', 'BLACKLISTED_AFFILIATE_IPADDR'],
                             [e.eventType for e in events])

    def test_handleEvent_null_counters_emit_nothing(self):
        for ip, fixture in [('8.8.8.8', 'ip_8.8.8.8.json'), ('185.94.111.1', 'ip_185.94.111.1_no_reports.json')]:
            with self.subTest(ip=ip), self.harness() as h:
                h.route(API.format(ip.replace('.', r'\.')), text=fixture_text(f'sfp_isc/{fixture}'))

                self.assertEqual([], h.run('IP_ADDRESS', ip))
                self.assertFalse(h.module.errorState)

    def test_handleEvent_record_for_another_address_is_ignored(self):
        # The IPv6 placeholder ("number": false, attacks 3) must never count as a hit, even if an
        # IPv4 query were answered with it.
        with self.harness() as h:
            h.route(API.format(r'1\.2\.3\.4'), text=fixture_text('sfp_isc/ip_ipv6_placeholder.json'))
            self.assertEqual([], h.run('IP_ADDRESS', '1.2.3.4'))

            placeholder = fixture_json('sfp_isc/ip_ipv6_placeholder.json')
            self.assertFalse(placeholder['ip']['number'])
            self.assertEqual(3, placeholder['ip']['attacks'])

    def test_ipv6_events_are_not_watched(self):
        module = sfp_isc()
        self.assertNotIn('IPV6_ADDRESS', module.watchedEvents())
        self.assertNotIn('AFFILIATE_IPV6_ADDRESS', module.watchedEvents())

    def test_handleEvent_error_and_malformed_replies_emit_nothing(self):
        for body in [fixture_text('sfp_isc/ip_bad_address.json'), '<html>oops</html>', '[]', '{"ip": null}']:
            with self.subTest(body=body), self.harness() as h:
                h.route(API.format(r'1\.2\.3\.4'), text=body)

                self.assertEqual([], h.run('IP_ADDRESS', '1.2.3.4'))
                self.assertFalse(h.module.errorState)

    def test_handleEvent_http_failures_set_errorState(self):
        for code, body in [(429, 'Too Many Requests'), (500, 'error'), (200, None), (200, '')]:
            with self.subTest(code=code, body=body), self.harness() as h:
                h.route(r'isc\.sans\.edu', text=body, code=code)

                self.assertEqual([], h.run('IP_ADDRESS', '1.85.2.119'))
                self.assertTrue(h.module.errorState)
                self.assertEqual([], h.run('IP_ADDRESS', '1.85.2.120'))
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_affiliates_disabled_makes_no_request(self):
        with self.harness(checkaffiliates=False) as h:
            self.assertEqual([], h.run('AFFILIATE_IPADDR', '1.85.2.119'))
            self.assertEqual([], h.requests)

    def test_handleEvent_duplicate_is_queried_once(self):
        with self.harness() as h:
            h.route(API.format(r'1\.85\.2\.119'), text=fixture_text('sfp_isc/ip_documented_attacker.json'))
            h.run('IP_ADDRESS', '1.85.2.119')
            self.assertEqual([], h.run('IP_ADDRESS', '1.85.2.119'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_identifies_itself_instead_of_the_stock_user_agent(self):
        # ISC redirects the stock SpiderFoot User-Agent (Firefox 62) to /properbots.html.
        with self.harness(_useragent=self.default_options['_useragent']) as h:
            h.route(API.format(r'1\.85\.2\.119'), text=fixture_text('sfp_isc/ip_documented_attacker.json'))
            h.run('IP_ADDRESS', '1.85.2.119')

            self.assertEqual(sfp_isc.USER_AGENT, h.requests[0]['useragent'])
            self.assertNotIn('Firefox', h.requests[0]['useragent'])

    def test_handleEvent_properbots_redirect_sets_errorState(self):
        with self.harness() as h:
            h.route(r'isc\.sans\.edu', text=fixture_text('sfp_isc/properbots.txt'),
                    realurl='https://isc.sans.edu/properbots.html')

            self.assertEqual([], h.run('IP_ADDRESS', '1.85.2.119'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '1.85.2.120'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_paces_requests_to_one_per_second(self):
        with self.harness() as h:
            h.route(r'isc\.sans\.edu', text=fixture_text('sfp_isc/ip_8.8.8.8.json'))
            with mock.patch('modules.sfp_isc.time.monotonic', side_effect=[100.0, 100.0, 100.25, 101.0]):
                h.run('IP_ADDRESS', '8.8.8.8')
                h.run('IP_ADDRESS', '8.8.4.4')

            self.assertEqual(2, len(h.requests))
            self.sleep.assert_called_once()
            self.assertAlmostEqual(0.75, self.sleep.call_args[0][0])
