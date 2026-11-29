# Fixtures (test/unit/modules/fixtures/sfp_email/), captured 2026-11-29:
#   rfc-editor_contact.html - the role-address entries of https://www.rfc-editor.org/contact/
#     (now a 301 to https://www.rfc-editor.org/about/contact/, same entries)
#     (list items and the matching Nuxt JSON payload; entries naming people left out)
#   public_suffix_list.dat - https://publicsuffix.org/list/effective_tld_names.dat
#     header and ICANN section markers, trimmed to the suffixes the tests use
import unittest

from modules.sfp_email import sfp_email
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleEmail(unittest.TestCase):

    def test_opts(self):
        module = sfp_email()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_email()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_email()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_email()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_target_web_content_containing_email_address_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_email()
        # setup() writes into the class-level opts dict; keep it out of other tests
        module.opts = dict(module.opts)
        # A scan passes the downloaded public suffix list as lines (sfscan.py), not its URL
        module.setup(sf, {'_internettlds': fixture_text('sfp_email/public_suffix_list.dat').splitlines(),
                          '_genericusers': self.default_options['_genericusers']})

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'EMAILADDR'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = 'firstname.lastname@spiderfoot.net'
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_email)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'TARGET_WEB_CONTENT'
        event_data = '<p>sample data firstname.lastname@spiderfoot.net sample data.</p>'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))


class TestModuleEmailHarness(unittest.TestCase):

    def opts(self):
        return {'_internettlds': fixture_text('sfp_email/public_suffix_list.dat').splitlines(),
                '_genericusers': self.default_options['_genericusers']}

    def test_target_and_affiliate_addresses_in_contact_page(self):
        with ModuleHarness(sfp_email, self.default_options, opts=self.opts(), target_value='rfc-editor.org') as h:
            evt = h.event('TARGET_WEB_CONTENT', fixture_text('sfp_email/rfc-editor_contact.html'), module='sfp_spider')
            evt.moduleDataSource = 'Target Website'
            h.module.handleEvent(evt)
            self.assertEqual(['rfc-editor@rfc-editor.org', 'rfc-interest@rfc-editor.org'], h.data('EMAILADDR'))
            self.assertEqual(['legal@ietf.org', 'support@ietf.org'], h.data('AFFILIATE_EMAILADDR'))
            self.assertEqual([], h.data('EMAILADDR_GENERIC'))
            self.assertEqual({'Target Website'}, {e.moduleDataSource for e in h.emitted()})

    def test_generic_address_on_target_domain(self):
        with ModuleHarness(sfp_email, self.default_options, opts=self.opts()) as h:
            h.run('TARGET_WEB_CONTENT', '<a href="mailto:Webmaster@SpiderFoot.net">Webmaster@SpiderFoot.net</a>')
            self.assertEqual(['webmaster@spiderfoot.net'], h.data('EMAILADDR_GENERIC'))
            self.assertEqual(1, len(h.emitted()))
            self.assertEqual('Unknown', h.emitted()[0].moduleDataSource)

    def test_json_and_html_escaped_addresses(self):
        content = ('<script>{"contact":"\\u003cweb@spiderfoot.net\\u003e","press":"press\\u0040spiderfoot.net"}</script>'
                   '<p>info&#64;spiderfoot.net</p>')
        with ModuleHarness(sfp_email, self.default_options, opts=self.opts()) as h:
            h.run('TARGET_WEB_CONTENT', content)
            self.assertEqual(['info@spiderfoot.net', 'press@spiderfoot.net', 'web@spiderfoot.net'], h.data('EMAILADDR'))

    def test_affiliate_whois_addresses(self):
        with ModuleHarness(sfp_email, self.default_options, opts=self.opts(), target_value='github.com') as h:
            h.run('AFFILIATE_DOMAIN_WHOIS', 'Registrar Abuse Contact Email: abusecomplaints@markmonitor.com\n')
            self.assertEqual(['abusecomplaints@markmonitor.com'], h.data('AFFILIATE_EMAILADDR'))

    def test_raw_profiles_found_by_name_are_not_searched(self):
        raw = '{"bio": "contact: someone@gmail.com"}'
        for module in ('sfp_forumaccounts', 'sfp_gamingprofiles', 'sfp_telegram', 'sfp_tool_userscanner', 'sfp_youtube'):
            with self.subTest(module=module), ModuleHarness(sfp_email, self.default_options, opts=self.opts()) as h:
                h.module.handleEvent(h.event('RAW_RIR_DATA', raw, module=module))
                self.assertEqual([], h.emitted())
        # Other modules' raw records (a keyed API's registration data, say) are still searched.
        with ModuleHarness(sfp_email, self.default_options, opts=self.opts()) as h:
            h.module.handleEvent(h.event('RAW_RIR_DATA', raw, module='sfp_hunter'))
            self.assertEqual(['someone@gmail.com'], h.data('AFFILIATE_EMAILADDR'))

    def test_addresses_with_unknown_suffix_are_ignored(self):
        with ModuleHarness(sfp_email, self.default_options, opts=self.opts()) as h:
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', '<img src="logo@2x.png"> user@example.invalid'))

    def test_content_without_addresses_produces_nothing(self):
        with ModuleHarness(sfp_email, self.default_options, opts=self.opts()) as h:
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', '<p>Contact us through the form below.</p>'))
