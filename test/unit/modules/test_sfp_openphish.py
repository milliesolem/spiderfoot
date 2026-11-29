# Fixtures (test/unit/modules/fixtures/sfp_openphish/):
#   feed.txt  real GET https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt
#             (where https://openphish.com/feed.txt now redirects), 2026-11-29, trimmed to its first ten
#             and last two lines
import unittest

from modules.sfp_openphish import sfp_openphish
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

FEED = r'^https://raw\.githubusercontent\.com/openphish/public_feed/refs/heads/main/feed\.txt$'
SFURL = '<SFURL>https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt</SFURL>'


class TestModuleOpenphish(unittest.TestCase):

    def test_opts(self):
        module = sfp_openphish()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_openphish()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_openphish()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_openphish()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, feed=None, **opts):
        h = ModuleHarness(sfp_openphish, self.default_options, opts={**self.default_options, **opts},
                          target_value='spiderfoot.net', target_type='INTERNET_NAME')
        h.route(FEED, text=fixture_text('sfp_openphish/feed.txt') if feed is None else feed)
        return h

    def test_handleEvent_listed_host(self):
        with self.harness() as h:
            events = h.run('INTERNET_NAME', 'asteriod-v7.github.io')

            text = f'OpenPhish [asteriod-v7.github.io]\n{SFURL}'
            self.assertEqual([('MALICIOUS_INTERNET_NAME', text), ('BLACKLISTED_INTERNET_NAME', text)],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual('asteriod-v7.github.io', events[0].sourceEvent.data)

    def test_handleEvent_last_line_and_case_insensitive(self):
        with self.harness() as h:
            self.assertEqual(2, len(h.run('INTERNET_NAME', 'WWW.JerseySUS.online')))

    def test_handleEvent_affiliates_and_cohosts(self):
        with self.harness() as h:
            h.run('AFFILIATE_INTERNET_NAME', 'freeloginxfinity.weebly.com')
            h.run('CO_HOSTED_SITE', 'ads-6mgu.vercel.app')

            self.assertEqual([f'OpenPhish [freeloginxfinity.weebly.com]\n{SFURL}'],
                             h.data('MALICIOUS_AFFILIATE_INTERNET_NAME'))
            self.assertEqual([f'OpenPhish [freeloginxfinity.weebly.com]\n{SFURL}'],
                             h.data('BLACKLISTED_AFFILIATE_INTERNET_NAME'))
            self.assertEqual([f'OpenPhish [ads-6mgu.vercel.app]\n{SFURL}'], h.data('MALICIOUS_COHOST'))
            self.assertEqual([f'OpenPhish [ads-6mgu.vercel.app]\n{SFURL}'], h.data('BLACKLISTED_COHOST'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_parent_domains_and_unlisted_hosts_emit_nothing(self):
        with self.harness() as h:
            for host in ['github.io', 'gitbook.io', 'weebly.com', 'spiderfoot.net', 'reverification']:
                self.assertEqual([], h.run('INTERNET_NAME', host))
            self.assertFalse(h.module.errorState)

    def test_parseBlacklist_strips_ports_credentials_and_brackets(self):
        # Shapes seen in other phishing feeds; the community feed had none on the day of capture.
        with self.harness() as h:
            hosts = h.module.parseBlacklist('\n'.join([
                'https://Login.Example-Bank.com:8443/verify',
                'http://user:pass@phish.example.org/',
                'http://[2001:db8::1]/x',
                'http://localhost/',
                'not a url',
                '',
            ]))
            self.assertEqual({'login.example-bank.com', 'phish.example.org'}, hosts)

    def test_multi_tenant_hosts_are_never_reported(self):
        # A phishing form on docs.google.com or a page on github.com is one tenant's content; a
        # tenant's own subdomain (*.github.io, *.weebly.com) is the tenant's host and still counts.
        feed = '\n'.join([
            'https://docs.google.com/forms/d/e/1FAIpQLSf/viewform',
            'https://sites.google.com/view/secure-login-1',
            'https://github.com/someone/login/blob/main/index.html',
            'https://forms.office.com/r/AbCdEf',
            'https://bit.ly/3AbCdEf',
            'https://www.dropbox.com/scl/fi/abc/invoice.html',
            'https://asteriod-v7.github.io/',
        ])
        with self.harness(feed=feed) as h:
            self.assertEqual({'asteriod-v7.github.io'}, h.module.parseBlacklist(feed))
            for host in ('docs.google.com', 'sites.google.com', 'github.com', 'forms.office.com', 'bit.ly', 'www.dropbox.com'):
                self.assertEqual([], h.run('AFFILIATE_INTERNET_NAME', host))
            self.assertEqual(2, len(h.run('INTERNET_NAME', 'asteriod-v7.github.io')))
            self.assertFalse(h.module.errorState)

    def test_list_of_only_multi_tenant_hosts_is_not_an_error(self):
        # Every entry dropped as multi-tenant is a real list that flags nothing, not an error page:
        # it is cached and kept for the scan, and the module keeps working.
        feed = 'https://docs.google.com/forms/d/e/1FAIpQLSf/viewform\nhttps://bit.ly/3AbCdEf\n'
        with self.harness(feed=feed) as h:
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertEqual([], h.run('INTERNET_NAME', 'docs.google.com'))
            self.assertFalse(h.module.errorState)
            self.assertEqual(feed, h.cache['openphish'])
            self.assertEqual(1, len(h.requests))
        with self.harness() as h:
            h.cache['openphish'] = feed
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertEqual([], h.requests)
            self.assertFalse(h.module.errorState)

    def test_handleEvent_fetch_failure_sets_errorState(self):
        for code, body in [(404, '404: Not Found'), (200, None), (200, '')]:
            with self.subTest(code=code, body=body), ModuleHarness(sfp_openphish, self.default_options,
                                                                    opts=self.default_options) as h:
                h.route(FEED, text=body, code=code)

                self.assertEqual([], h.run('INTERNET_NAME', 'asteriod-v7.github.io'))
                self.assertTrue(h.module.errorState)
                self.assertEqual([], h.run('INTERNET_NAME', 'ads-6mgu.vercel.app'))
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_disabled_checks_make_no_requests(self):
        with self.harness(checkaffiliates=False, checkcohosts=False) as h:
            self.assertEqual([], h.run('AFFILIATE_INTERNET_NAME', 'freeloginxfinity.weebly.com'))
            self.assertEqual([], h.run('CO_HOSTED_SITE', 'ads-6mgu.vercel.app'))
            self.assertEqual([], h.requests)

    def test_handleEvent_uses_cached_feed(self):
        with self.harness() as h:
            h.cache['openphish'] = 'https://cached-phish.example.com/login\n'
            self.assertEqual(2, len(h.run('INTERNET_NAME', 'cached-phish.example.com')))
            self.assertEqual([], h.requests)

    def test_handleEvent_feed_without_urls_sets_errorState(self):
        with ModuleHarness(sfp_openphish, self.default_options, opts=self.default_options) as h:
            h.route(FEED, text='<!DOCTYPE html><html><body>Rate limited</body></html>')

            self.assertEqual([], h.run('INTERNET_NAME', 'asteriod-v7.github.io'))
            self.assertTrue(h.module.errorState)
            self.assertNotIn('openphish', h.cache)

    def test_handleEvent_feed_is_fetched_and_parsed_once(self):
        with self.harness() as h:
            calls = []
            parse = h.module.parseBlacklist
            h.module.parseBlacklist = lambda data: calls.append(1) or parse(data)

            h.run('INTERNET_NAME', 'asteriod-v7.github.io')
            h.run('INTERNET_NAME', 'ads-6mgu.vercel.app')
            h.run('INTERNET_NAME', 'spiderfoot.net')

            self.assertEqual(2, len(h.emitted('MALICIOUS_INTERNET_NAME')))
            self.assertEqual(1, len(calls))
            self.assertEqual(1, len(h.requests))
            self.assertEqual(fixture_text('sfp_openphish/feed.txt'), h.cache['openphish'])

    def test_handleEvent_cached_copy_without_urls_is_downloaded_again(self):
        with self.harness() as h:
            h.cache['openphish'] = '<html>error</html>'
            self.assertEqual(2, len(h.run('INTERNET_NAME', 'asteriod-v7.github.io')))
            self.assertEqual(1, len(h.requests))
            self.assertEqual(fixture_text('sfp_openphish/feed.txt'), h.cache['openphish'])
