# Fixtures (https://www.googletagmanager.com/gtm.js?id=<container>), cut down from real responses captured
# 2026-11-29. Each keeps the real `var data = {"resource": ..., "runtime": ..., "blob": ...};` prologue with a
# selection of the container's own macros/tags/predicates, the start of the real "blob" and a few real lines of
# the Tag Manager library that follows it:
#   fixtures/sfp_google_tag_manager/gtm_mozilla_trimmed.js: GTM-MW3R8V (www.mozilla.org): hostname lookup tables,
#       a server-side tagging URL and hostname trigger conditions.
#   fixtures/sfp_google_tag_manager/gtm_spiderfoot_trimmed.js: GTM-KBP9RXG (www.spiderfoot.net): one trigger on
#       an intel471.com URL.
#   fixtures/sfp_google_tag_manager/gtm_cloudflare_trimmed.js: GTM-NDGPDFZ (cloudflare.com), real fragments of the
#       capture: a hostname lookup table, hostname trigger conditions and, in "runtime", the Bing UET and LinkedIn
#       Insight gallery template code with the vendors' endpoints (bat.bing.com, snap.licdn.com, px.ads.linkedin.com).
#   fixtures/sfp_google_tag_manager/gtm_unknown_container.js: GTM-ZZZZZZZZZZ, an ID with no container. Google still
#       answers HTTP 200 with an empty container plus the library (which embeds www.google.com,
#       adservice.google.com, cct.google, ad.doubleclick.net and www.googletagmanager.com).
import unittest

from modules.sfp_google_tag_manager import sfp_google_tag_manager
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

GTM = r'www\.googletagmanager\.com/gtm\.js\?id='
TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', 'tv', 'google', 'js', 'click', 'video',
        '// ===END ICANN DOMAINS===']
GOOGLE_HOSTS = ['www.google.com', 'adservice.google.com', 'cct.google', 'ad.doubleclick.net',
                'www.googletagmanager.com', 'google.com', 'doubleclick.net', 'googletagmanager.com']


class TestModulesGoogleTagManager(unittest.TestCase):

    def test_opts(self):
        module = sfp_google_tag_manager()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_google_tag_manager()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_google_tag_manager()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_google_tag_manager()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target='mozilla.org', **opts):
        return ModuleHarness(sfp_google_tag_manager, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, **opts},
                             target_value=target, target_type='INTERNET_NAME')

    def resolve_all(self, h, hosts):
        for host in hosts:
            h.dns_answer('A', host, ['192.0.2.10'])

    def test_handleEvent_mozilla_container(self):
        with self.harness() as h:
            h.route(GTM + r'GTM-MW3R8V$', text=fixture_text('sfp_google_tag_manager/gtm_mozilla_trimmed.js'))
            self.resolve_all(h, ['www.mozilla.org', 'gtm.mozilla.org', 'www.allizom.org', 'www-dev.allizom.org',
                                 'gtm.allizom.org', 'gtm-dev.allizom.org'] + GOOGLE_HOSTS)
            h.run('WEB_ANALYTICS_ID', 'Google Tag Manager: GTM-MW3R8V')

            self.assertEqual(['https://www.googletagmanager.com/gtm.js?id=GTM-MW3R8V'], h.urls())
            self.assertEqual(['gtm.mozilla.org', 'www.mozilla.org'], h.data('INTERNET_NAME'))
            self.assertEqual(['gtm-dev.allizom.org', 'gtm.allizom.org', 'www-dev.allizom.org', 'www.allizom.org'],
                             h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual({'INTERNET_NAME', 'AFFILIATE_INTERNET_NAME'}, h.types())

    def test_handleEvent_affiliate_domain(self):
        with self.harness(target='spiderfoot.net') as h:
            h.route(GTM, text=fixture_text('sfp_google_tag_manager/gtm_spiderfoot_trimmed.js'))
            self.resolve_all(h, ['intel471.com'] + GOOGLE_HOSTS)
            events = h.run('WEB_ANALYTICS_ID', 'Google Tag Manager: GTM-KBP9RXG')

            self.assertEqual([('AFFILIATE_INTERNET_NAME', 'intel471.com'), ('AFFILIATE_DOMAIN_NAME', 'intel471.com')],
                             [(e.eventType, e.data) for e in events])

    def test_handleEvent_ignores_google_library_hosts_and_event_names(self):
        with self.harness() as h:
            h.route(GTM, text=fixture_text('sfp_google_tag_manager/gtm_mozilla_trimmed.js'))
            self.resolve_all(h, ['www.mozilla.org', 'gtm.mozilla.org', 'www.allizom.org', 'www-dev.allizom.org',
                                 'gtm.allizom.org', 'gtm-dev.allizom.org', 'gtm.js', 'gtm.click'] + GOOGLE_HOSTS)
            h.run('WEB_ANALYTICS_ID', 'Google Tag Manager: GTM-MW3R8V')

            emitted = [e.data for e in h.emitted()]
            for host in GOOGLE_HOSTS + ['gtm.js', 'gtm.click']:
                self.assertNotIn(host, emitted)

    def test_handleEvent_ignores_vendor_template_endpoints(self):
        vendors = ['bat.bing.com', 'snap.licdn.com', 'px.ads.linkedin.com']
        with self.harness(target='cloudflare.com', verify=False) as h:
            h.route(GTM, text=fixture_text('sfp_google_tag_manager/gtm_cloudflare_trimmed.js'))
            h.run('WEB_ANALYTICS_ID', 'Google Tag Manager: GTM-NDGPDFZ')

            self.assertEqual(['community.cloudflare.com', 'www.cloudflare.com'], h.data('INTERNET_NAME'))
            self.assertEqual(['cloudflare.tv', 'www.cloudflare.tv'], h.data('AFFILIATE_INTERNET_NAME'))
            self.assertEqual(['cloudflare.tv'], h.data('AFFILIATE_DOMAIN_NAME'))
            emitted = [e.data for e in h.emitted()]
            for host in vendors + GOOGLE_HOSTS:
                self.assertNotIn(host, emitted)

    def test_containerConfig_stops_at_next_top_level_key_only(self):
        module = sfp_google_tag_manager()
        script = 'var data = {\n"resource": {"macros":[{"function":"__v","vtp_name":"runtime"},' \
            '{"function":"__v","vtp_name":"blob"}],"predicates":[{"arg1":"www.example.com"}]}\n,"runtime":[' \
            '[52,"m","https://bat.bing.com/bat.js"]]\n,"blob":{"21":"www.googletagmanager.com"}\n};'
        config = module.containerConfig(script)
        self.assertIn('"arg1":"www.example.com"', config)
        self.assertNotIn('bat.bing.com', config)
        self.assertNotIn('googletagmanager', config)
        self.assertIsNone(module.containerConfig(''))
        self.assertIsNone(module.containerConfig('<html></html>'))

    def test_handleEvent_unknown_container_emits_nothing(self):
        with self.harness(target='spiderfoot.net') as h:
            h.route(GTM, text=fixture_text('sfp_google_tag_manager/gtm_unknown_container.js'))
            self.resolve_all(h, GOOGLE_HOSTS)
            self.assertEqual([], h.run('WEB_ANALYTICS_ID', 'Google Tag Manager: GTM-ZZZZZZZZZZ'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_verify_drops_unresolved_hosts(self):
        with self.harness() as h:
            h.route(GTM, text=fixture_text('sfp_google_tag_manager/gtm_mozilla_trimmed.js'))
            self.resolve_all(h, ['www.mozilla.org'])
            h.run('WEB_ANALYTICS_ID', 'Google Tag Manager: GTM-MW3R8V')
            self.assertEqual(['www.mozilla.org'], [e.data for e in h.emitted()])

    def test_handleEvent_without_verify_emits_unresolved_hosts(self):
        with self.harness(verify=False) as h:
            h.route(GTM, text=fixture_text('sfp_google_tag_manager/gtm_mozilla_trimmed.js'))
            h.run('WEB_ANALYTICS_ID', 'Google Tag Manager: GTM-MW3R8V')
            self.assertEqual(['gtm.mozilla.org', 'www.mozilla.org'], h.data('INTERNET_NAME'))
            self.assertEqual(4, len(h.data('AFFILIATE_INTERNET_NAME')))

    def test_handleEvent_ignores_other_analytics_networks(self):
        with self.harness() as h:
            self.assertEqual([], h.run('WEB_ANALYTICS_ID', 'Google Analytics: G-MQ7767QQQW'))
            self.assertEqual([], h.run('WEB_ANALYTICS_ID', 'Google Tag Manager: not-a-gtm-id'))
            self.assertEqual([], h.run('WEB_ANALYTICS_ID', 'malformed'))
            self.assertEqual([], h.requests)

    def test_handleEvent_http_error_emits_nothing(self):
        with self.harness() as h:
            h.route(GTM, text='Not Found', code=404)
            self.assertEqual([], h.run('WEB_ANALYTICS_ID', 'Google Tag Manager: GTM-MW3R8V'))

    def test_handleEvent_non_container_response_emits_nothing(self):
        with self.harness() as h:
            h.route(GTM, text='<html><body>https://www.mozilla.org/ moved</body></html>')
            h.dns_answer('A', 'www.mozilla.org', ['192.0.2.10'])
            self.assertEqual([], h.run('WEB_ANALYTICS_ID', 'Google Tag Manager: GTM-MW3R8V'))
