# Fixtures (test/unit/modules/fixtures/sfp_dnsdumpster/), captured 2026-11-29
# with a browser User-Agent:
#   home.html                 - https://dnsdumpster.com/ trimmed to <head> and the
#                               HTMX search form (hx-post="/htmld/", hx-headers)
#   htmld_spiderfoot.net.html - POST https://dnsdumpster.com/htmld/ target=spiderfoot.net,
#                               trimmed to three A-record rows and the first MX, NS
#                               and TXT rows
import unittest

from modules.sfp_dnsdumpster import sfp_dnsdumpster
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleDnsDumpster(unittest.TestCase):

    def test_opts(self):
        module = sfp_dnsdumpster()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_dnsdumpster()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_dnsdumpster()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_dnsdumpster()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self):
        return ModuleHarness(sfp_dnsdumpster, self.default_options, opts=self.default_options,
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_reports_subdomains(self):
        with self.harness() as h:
            h.route(r'^https://dnsdumpster\.com/$', text=fixture_text('sfp_dnsdumpster/home.html'), method='GET')
            h.route(r'^https://dnsdumpster\.com/htmld/$', text=fixture_text('sfp_dnsdumpster/htmld_spiderfoot.net.html'),
                    method='POST')
            h.dns_answer('A', 'www.spiderfoot.net', ['216.150.16.65', '216.150.1.65'])
            h.dns_answer('A', 'mail.hx.spiderfoot.net', ['134.209.128.174'])

            events = h.run('DOMAIN_NAME', 'spiderfoot.net')

            self.assertEqual([('INTERNET_NAME', 'mail.hx.spiderfoot.net'),
                              ('INTERNET_NAME_UNRESOLVED', 'login.hxe.spiderfoot.net'),
                              ('INTERNET_NAME', 'www.spiderfoot.net')],
                             [(e.eventType, e.data) for e in events])
            self.assertTrue(all(e.sourceEvent.data == 'spiderfoot.net' for e in events))

            post = h.requests[1]
            self.assertEqual('POST', post['method'])
            self.assertEqual({'target': 'spiderfoot.net'}, post['postData'])
            # Headers come from the form's hx-headers attribute, plus the HTMX ones.
            self.assertEqual('', post['headers']['Authorization'])
            self.assertEqual('true', post['headers']['HX-Request'])
            self.assertEqual([], h.unmatched)

    def test_parseHosts_ignores_banner_text_and_other_domains(self):
        hosts = sfp_dnsdumpster().parseHosts(fixture_text('sfp_dnsdumpster/htmld_spiderfoot.net.html'), 'spiderfoot.net')
        # ".hxe.spiderfoot.net" appears only as a certificate CN inside a banner cell.
        self.assertEqual(['mail.hx.spiderfoot.net', 'login.hxe.spiderfoot.net', 'www.spiderfoot.net'], hosts)
        self.assertEqual([], sfp_dnsdumpster().parseHosts('<table><tr><td>20 mailsec.protonmail.ch</td></tr></table>',
                                                          'spiderfoot.net'))

    def test_parseSearchForm_follows_the_form(self):
        url, headers = sfp_dnsdumpster().parseSearchForm(fixture_text('sfp_dnsdumpster/home.html'))
        self.assertEqual('https://dnsdumpster.com/htmld/', url)
        self.assertEqual({'Authorization': ''}, headers)

    def test_handleEvent_form_missing_sets_errorState(self):
        with self.harness() as h:
            h.route(r'^https://dnsdumpster\.com/$', text='<html><body>Under maintenance</body></html>')
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_rate_limited_sets_errorState(self):
        with self.harness() as h:
            h.route(r'^https://dnsdumpster\.com/$', text=fixture_text('sfp_dnsdumpster/home.html'), method='GET')
            h.route(r'htmld', text='Too Many Requests', code=429, method='POST')
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_unreachable_site(self):
        with self.harness() as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_no_results(self):
        with self.harness() as h:
            h.route(r'^https://dnsdumpster\.com/$', text=fixture_text('sfp_dnsdumpster/home.html'), method='GET')
            h.route(r'htmld', text='<div class="main-alert">No results</div>', method='POST')
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))

    def test_handleEvent_skips_subdomains_of_target_and_duplicates(self):
        with self.harness() as h:
            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))
            self.assertEqual([], h.requests)
            h.route(r'^https://dnsdumpster\.com/$', text=fixture_text('sfp_dnsdumpster/home.html'), method='GET')
            h.route(r'htmld', text=fixture_text('sfp_dnsdumpster/htmld_spiderfoot.net.html'), method='POST')
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            n = len(h.requests)
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual(n, len(h.requests))
