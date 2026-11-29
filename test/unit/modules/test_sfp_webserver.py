# Fixtures (test/unit/modules/fixtures/sfp_webserver/):
#   intel471_headers.json  - response headers of https://www.intel471.com/ (where
#                            spiderfoot.net redirects), curl, 2026-11-29
#   wireshark_headers.json - response headers of https://www.wireshark.org/, 2026-11-29
#   python_robots_headers.json - HEAD https://www.python.org/robots.txt, 2026-11-29
#                            (CSP only in Content-Security-Policy-Report-Only)
#   legacy_php_redirect_headers.json - synthetic Apache/PHP 302 with a relative
#                            Location (allowed by RFC 9110 section 10.2.2) and
#                            mixed-case header names as some producers send them.
import json

import unittest

from modules.sfp_webserver import sfp_webserver
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text


def _headers(h, data, url, module='sfp_spider'):
    evt = h.event('WEBSERVER_HTTPHEADERS', data, module=module)
    evt.actualSource = url
    before = len(h.events)
    h.module.handleEvent(evt)
    return h.events[before:]


class TestModuleWebserver(unittest.TestCase):

    def test_opts(self):
        module = sfp_webserver()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_webserver()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_webserver()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_webserver()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_vercel_headers(self):
        with ModuleHarness(sfp_webserver, self.default_options, target_value='intel471.com') as h:
            events = _headers(h, fixture_text('sfp_webserver/intel471_headers.json'), 'https://www.intel471.com/')

            self.assertEqual(['Vercel'], h.data('WEBSERVER_BANNER'))
            self.assertEqual(['Next.js'], h.data('WEBSERVER_TECHNOLOGY'))
            self.assertEqual([], h.data('LINKED_URL_INTERNAL'))
            # frame-ancestors of the enforced CSP (https://*.sanity.studio is a
            # pattern and skipped), then the report-only policy, each host once
            self.assertEqual([
                'https://www.sanity.io', 'https://intel471.sanity.studio', 'https://staging-intel471.sanity.studio',
                'https://www.googletagmanager.com', 'https://cmp.osano.com', 'https://acsbapp.com',
                'https://js.hs-scripts.com', 'https://js.hsforms.net', 'https://lltrck.com',
                'https://mimoto-agent-releases.s3.us-west-1.amazonaws.com', 'https://va.vercel-scripts.com',
                'https://cdn.sanity.io', 'https://fo9xc2x1.api.sanity.io', 'https://641MIWOHXO-dsn.algolia.net',
                'https://captcha.mimoto.ai', 'https://vitals.vercel-insights.com', 'https://forms.hsforms.com',
                'https://www.youtube-nocookie.com', 'https://open.spotify.com',
            ], h.data('LINKED_URL_EXTERNAL'))
            self.assertEqual({'WEBSERVER_BANNER', 'WEBSERVER_TECHNOLOGY', 'LINKED_URL_EXTERNAL'},
                             {e.eventType for e in events})

    def test_handleEvent_csp_hosts_are_reported_once_without_wildcards(self):
        with ModuleHarness(sfp_webserver, self.default_options, target_value='wireshark.org') as h:
            _headers(h, fixture_text('sfp_webserver/wireshark_headers.json'), 'https://www.wireshark.org/')
            self.assertEqual(['https://conference.wireshark.org', 'https://ticketing.wireshark.org'], h.data('LINKED_URL_INTERNAL'))
            self.assertEqual([
                'https://static.cloudflareinsights.com',
                'https://cloudflareinsights.com',
                'https://cdn.jsdelivr.net',
                'https://ipv6.google.com',
                'https://ipv4.google.com',
                'https://www.youtube.com',
                'https://www.youtube-nocookie.com',
                'https://wiresharkfoundation.uriports.com/reports/report',
            ], h.data('LINKED_URL_EXTERNAL'))
            self.assertEqual(['cloudflare'], h.data('WEBSERVER_BANNER'))
            self.assertEqual([], h.data('WEBSERVER_TECHNOLOGY'))

    def test_handleEvent_report_only_csp(self):
        with ModuleHarness(sfp_webserver, self.default_options, target_value='python.org') as h:
            _headers(h, fixture_text('sfp_webserver/python_robots_headers.json'), 'https://www.python.org/robots.txt')
            self.assertEqual(['https://console.python.org', 'https://analytics.python.org'], h.data('LINKED_URL_INTERNAL'))
            self.assertEqual([
                'https://ajax.googleapis.com', 'https://server.ethicalads.io',
                'https://2p66nmmycsj3.statuspage.io', 'https://media.ethicalads.io',
            ], h.data('LINKED_URL_EXTERNAL'))
            self.assertEqual(['nginx'], h.data('WEBSERVER_BANNER'))

    def test_handleEvent_relative_redirect_and_cookie_technologies(self):
        with ModuleHarness(sfp_webserver, self.default_options) as h:
            _headers(h, fixture_text('sfp_webserver/legacy_php_redirect_headers.json'), 'https://spiderfoot.net/admin/index.php')
            self.assertEqual(['https://spiderfoot.net/login?next=%2Fadmin%2F'], h.data('LINKED_URL_INTERNAL'))
            self.assertEqual(['Apache/2.4.62 (Debian)'], h.data('WEBSERVER_BANNER'))
            self.assertEqual(['Laravel', 'PHP', 'PHP/8.2.24'], h.data('WEBSERVER_TECHNOLOGY'))

    def test_handleEvent_host_names_do_not_imply_page_technology(self):
        with ModuleHarness(sfp_webserver, self.default_options, target_value='php.net') as h:
            _headers(h, json.dumps({'server': 'myracloud'}), 'https://www.php.net/manual/en/')
            self.assertEqual(['myracloud'], h.data('WEBSERVER_BANNER'))
            self.assertEqual([], h.data('WEBSERVER_TECHNOLOGY'))

    def test_handleEvent_malformed_external_or_sourceless_headers_emit_nothing(self):
        with ModuleHarness(sfp_webserver, self.default_options) as h:
            self.assertEqual([], _headers(h, 'not json', 'https://spiderfoot.net/a'))
            self.assertEqual([], _headers(h, '["server", "nginx"]', 'https://spiderfoot.net/b'))
            self.assertEqual([], _headers(h, '{"server": "nginx"}', 'https://www.intel471.com/'))
            self.assertEqual([], _headers(h, '{"server": "nginx"}', None))
