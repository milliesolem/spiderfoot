# Fixtures (test/unit/modules/fixtures/sfp_company/), captured 2026-11-29:
#   github_footer.html - the "Legal and Resource Links" footer of https://github.com/
#   whois_github.com.txt - whois.markmonitor.com answer for github.com (registrant redacted)
#   ssl_certificate_issued_paypal.txt - str() of the subject of the www.paypal.com:443
#     certificate as sflib.parseCert returns it ("issued")
import unittest

from modules.sfp_company import sfp_company
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleCompany(unittest.TestCase):

    def test_opts(self):
        module = sfp_company()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_company()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_company()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_company()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_ssl_certificate_issued_containing_company_name_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_company()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'COMPANY_NAME'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "SpiderFoot Corporation"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_company)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'SSL_CERTIFICATE_ISSUED'
        event_data = 'O=SpiderFoot Corporation'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_domain_whois_containing_company_name_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_company()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'COMPANY_NAME'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "SpiderFoot Corporation"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_company)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'DOMAIN_WHOIS'
        event_data = 'Registrant Organization: SpiderFoot Corporation'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_target_web_content_containing_company_name_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_company()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'COMPANY_NAME'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "SpiderFoot Corporation"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_company)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'TARGET_WEB_CONTENT'
        event_data = '<p>Copyright SpiderFoot Corporation 2022.</p>'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))


class TestModuleCompanyHarness(unittest.TestCase):

    def web_content(self, h, data, url):
        evt = h.event('TARGET_WEB_CONTENT', data, module='sfp_spider')
        evt.actualSource = url
        before = len(h.events)
        h.module.handleEvent(evt)
        return h.events[before:]

    def test_company_name_in_page_footer(self):
        with ModuleHarness(sfp_company, self.default_options, target_value='github.com') as h:
            events = self.web_content(h, fixture_text('sfp_company/github_footer.html'), 'https://github.com/')
            self.assertEqual([('COMPANY_NAME', 'GitHub, Inc.')], [(e.eventType, e.data) for e in events])
            self.assertEqual('Unknown', events[0].moduleDataSource)

    def test_company_name_in_whois(self):
        with ModuleHarness(sfp_company, self.default_options, target_value='github.com') as h:
            evt = h.event('DOMAIN_WHOIS', fixture_text('sfp_company/whois_github.com.txt'))
            evt.moduleDataSource = 'whois.markmonitor.com'
            h.module.handleEvent(evt)
            self.assertEqual(['Markmonitor Inc.'], h.data('COMPANY_NAME'))
            self.assertEqual('whois.markmonitor.com', h.emitted('COMPANY_NAME')[0].moduleDataSource)

    def test_affiliate_whois_produces_affiliate_company_name(self):
        with ModuleHarness(sfp_company, self.default_options, target_value='spiderfoot.net') as h:
            h.run('AFFILIATE_DOMAIN_WHOIS', fixture_text('sfp_company/whois_github.com.txt'))
            self.assertEqual(['Markmonitor Inc.'], h.data('AFFILIATE_COMPANY_NAME'))
            self.assertEqual([], h.data('COMPANY_NAME'))

    def test_certificate_organisation_is_unescaped(self):
        with ModuleHarness(sfp_company, self.default_options, target_value='paypal.com') as h:
            h.run('SSL_CERTIFICATE_ISSUED', fixture_text('sfp_company/ssl_certificate_issued_paypal.txt'))
            self.assertEqual(['PayPal, Inc.'], h.data('COMPANY_NAME'))

    def test_certificate_organisation_parsing(self):
        self.assertEqual('PayPal, Inc.', sfp_company.certificateOrganization(
            fixture_text('sfp_company/ssl_certificate_issued_paypal.txt')))
        self.assertEqual('Example (UK) Ltd', sfp_company.certificateOrganization('<Name(C=GB,O=Example (UK) Ltd)>'))
        self.assertEqual('Sectigo Limited', sfp_company.certificateOrganization('<Name(C=GB,O=Sectigo Limited,CN=Sectigo DV E36)>'))
        self.assertIsNone(sfp_company.certificateOrganization('<Name(CN=github.com)>'))
        # OpenSSL one-line form (sfp_circllu): commas inside the value are not escaped
        self.assertEqual('GitHub, Inc.', sfp_company.certificateOrganization(
            'C=US, ST=California, L=San Francisco, O=GitHub, Inc., CN=github.com'))
        self.assertEqual('HotelClub Pty. Ltd.', sfp_company.certificateOrganization(
            'C=AU/postalCode=1230, ST=NSW, L=Sydney/street=680 George Street, O=HotelClub Pty. Ltd., OU=IT, CN=x.hotelclub.com'))
        # Slash form, and an organisation that is the last attribute
        self.assertEqual('Acme Widgets Inc', sfp_company.certificateOrganization('/C=US/O=Acme Widgets Inc/CN=acme.com'))
        self.assertEqual('Example Holdings Ltd', sfp_company.certificateOrganization('<Name(CN=www.example.com,O=Example Holdings Ltd)>'))

    def test_certificate_subject_forms_produce_company_name(self):
        subjects = [
            'C=US, ST=California, L=San Francisco, O=GitHub, Inc., CN=github.com',
            'C=US, ST=MARYLAND, L=Hanover, O=Allegis Group Inc, OU=IT, CN=*.apac.allegisgroup.com',
            '/C=US/O=Acme Widgets Inc/CN=acme.com',
        ]
        with ModuleHarness(sfp_company, self.default_options, target_value='github.com') as h:
            for subject in subjects:
                h.run('SSL_CERTIFICATE_ISSUED', subject)
            self.assertEqual(['GitHub, Inc.', 'Allegis Group Inc', 'Acme Widgets Inc'], h.data('COMPANY_NAME'))

    def test_certificate_without_organisation_produces_nothing(self):
        with ModuleHarness(sfp_company, self.default_options, target_value='github.com') as h:
            self.assertEqual([], h.run('SSL_CERTIFICATE_ISSUED', '<Name(CN=github.com)>'))

    def test_javascript_and_css_content_is_filtered(self):
        footer = fixture_text('sfp_company/github_footer.html')
        with ModuleHarness(sfp_company, self.default_options, target_value='github.com') as h:
            self.assertEqual([], self.web_content(h, footer, 'https://github.githubassets.com/assets/app-4b1f.js'))
            self.assertEqual([], self.web_content(h, footer, 'https://github.githubassets.com/assets/light.css?v=1'))
            # .jsp and .json pages are not JavaScript
            self.assertEqual(['GitHub, Inc.'], [e.data for e in self.web_content(h, footer, 'https://github.com/about.jsp')])

    def test_javascript_filter_can_be_disabled(self):
        with ModuleHarness(sfp_company, self.default_options, opts={'filterjscss': False}, target_value='github.com') as h:
            events = self.web_content(h, fixture_text('sfp_company/github_footer.html'), 'https://github.com/app.js')
            self.assertEqual(['GitHub, Inc.'], [e.data for e in events])

    def test_web_content_without_source_url_does_not_crash(self):
        with ModuleHarness(sfp_company, self.default_options, target_value='github.com') as h:
            events = self.web_content(h, fixture_text('sfp_company/github_footer.html'), None)
            self.assertEqual(['GitHub, Inc.'], [e.data for e in events])

    def test_company_name_at_end_of_data(self):
        with ModuleHarness(sfp_company, self.default_options) as h:
            h.run('DOMAIN_WHOIS', 'Registrant Organization: Example Widgets Pty Ltd')
            h.run('NETBLOCK_WHOIS', 'OrgName:        Cloudflare, Inc.')
            self.assertEqual(['Example Widgets Pty Ltd', 'Cloudflare, Inc.'], h.data('COMPANY_NAME'))

    def test_text_without_company_suffix_produces_nothing(self):
        with ModuleHarness(sfp_company, self.default_options) as h:
            self.assertEqual([], h.run('DOMAIN_WHOIS', 'Registrar: Example Registrar\nRegistrant Country: US\n'))
            self.assertEqual([], h.run('DOMAIN_WHOIS', 'Sales of LLC formation services'))
