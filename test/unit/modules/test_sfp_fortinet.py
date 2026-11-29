# Fixtures (sfp_fortinet/), captured 2026-11-29 from
# POST https://www.fortiguard.com/learnmore/check-blocklist (the backend of the
# lookup bar on https://www.fortiguard.com/services/antispam):
#   check_blocklist_listed.json  - reply for an IP listed on lists.blocklist.de/lists/mail.txt
#   check_blocklist_clean.json   - reply for 8.8.8.8
#   check_blocklist_invalid.html - head of the HTML page served for an unparseable body
import json

import unittest

from modules.sfp_fortinet import sfp_fortinet
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

URL = r'^https://www\.fortiguard\.com/learnmore/check-blocklist$'


class TestModuleFortinet(unittest.TestCase):

    def test_opts(self):
        module = sfp_fortinet()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_fortinet()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_fortinet()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_fortinet()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_fortinet, self.default_options, opts={**self.default_options, **opts},
                             target_value='1.13.79.149', target_type='IP_ADDRESS')

    def test_handleEvent_listed_ip_should_emit_malicious_and_blacklisted(self):
        with self.harness() as h:
            h.route(URL, text=fixture_text('sfp_fortinet/check_blocklist_listed.json'), method='POST')
            h.run('IP_ADDRESS', '1.13.79.149')

            text = "FortiGuard Antispam [1.13.79.149]\n<SFURL>https://www.fortiguard.com/services/antispam</SFURL>"
            self.assertEqual([text], h.data('MALICIOUS_IPADDR'))
            self.assertEqual([text], h.data('BLACKLISTED_IPADDR'))
            self.assertEqual({'MALICIOUS_IPADDR', 'BLACKLISTED_IPADDR'}, h.types())

            req = h.requests[0]
            self.assertEqual('POST', req['method'])
            self.assertEqual({'url': '1.13.79.149'}, json.loads(req['postData']))
            self.assertEqual('application/json', req['headers']['Content-Type'])

    def test_handleEvent_listed_affiliate_ipv6_should_emit_affiliate_types(self):
        with self.harness() as h:
            h.route(URL, json={'spam': True}, method='POST')
            h.run('AFFILIATE_IPV6_ADDRESS', '2001:db8::1')
            self.assertEqual(1, len(h.data('MALICIOUS_AFFILIATE_IPADDR')))
            self.assertEqual(1, len(h.data('BLACKLISTED_AFFILIATE_IPADDR')))
            self.assertIn('[2001:db8::1]', h.data('MALICIOUS_AFFILIATE_IPADDR')[0])

    def test_handleEvent_affiliates_disabled_should_not_query(self):
        with self.harness(checkaffiliates=False) as h:
            h.route(URL, json={'spam': True}, method='POST')
            self.assertEqual([], h.run('AFFILIATE_IPADDR', '1.13.79.149'))
            self.assertEqual([], h.requests)

    def test_handleEvent_clean_ip_should_emit_nothing(self):
        with self.harness() as h:
            h.route(URL, text=fixture_text('sfp_fortinet/check_blocklist_clean.json'), method='POST')
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_html_error_page_should_emit_nothing(self):
        with self.harness() as h:
            h.route(URL, text=fixture_text('sfp_fortinet/check_blocklist_invalid.html'), method='POST')
            self.assertEqual([], h.run('IP_ADDRESS', '1.13.79.149'))

    def test_handleEvent_error_message_should_emit_nothing(self):
        with self.harness() as h:
            h.route(URL, json={'message': 'Invalid input'}, method='POST')
            self.assertEqual([], h.run('IP_ADDRESS', '1.13.79.149'))

    def test_handleEvent_http_error_should_set_errorState(self):
        with self.harness() as h:
            h.route(URL, code=503, text='unavailable', method='POST')
            self.assertEqual([], h.run('IP_ADDRESS', '1.13.79.149'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '1.13.79.150'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_same_ip_should_be_queried_once(self):
        with self.harness() as h:
            h.route(URL, json={'spam': True}, method='POST')
            h.run('IP_ADDRESS', '1.13.79.149')
            h.run('IP_ADDRESS', '1.13.79.149')
            self.assertEqual(1, len(h.requests))
