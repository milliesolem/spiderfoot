# Fixtures (sfp_stevenblack_hosts/):
#   hosts - lines of https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
#   as served on 2026-11-29 (file dated 28 November 2026, 81,683 unique domains),
#   trimmed to the header with its localhost entries, a few blocked hosts
#   (one with an inline comment), the indented comment block and the
#   whitespace-only line that made the old parser raise IndexError.
import unittest

from modules.sfp_stevenblack_hosts import sfp_stevenblack_hosts
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

HOSTS = fixture_text('sfp_stevenblack_hosts/hosts')
OPTS = {'_fetchtimeout': 5, '_useragent': 'SpiderFoot'}
URL = 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts'


class TestModuleStevenblackHosts(unittest.TestCase):

    def test_opts(self):
        module = sfp_stevenblack_hosts()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_stevenblack_hosts()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_stevenblack_hosts()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_stevenblack_hosts()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, opts=None, **route):
        h = ModuleHarness(sfp_stevenblack_hosts, self.default_options, opts={**OPTS, **(opts or {})})
        h.route('^' + URL.replace('.', r'\.') + '$', **(route or {'text': HOSTS}))
        return h

    def test_parseBlocklist_real_file_layout(self):
        hosts = sfp_stevenblack_hosts().parseBlocklist(HOSTS)
        self.assertEqual({
            'ad-assets.futurecdn.net',
            'doubleclick.net',
            'ads.google.com',
            'docs.pipenv.org',
            '0.jump.shinyalto.pro',
        }, hosts)

    def test_handleEvent_blocked_affiliate_host(self):
        with self.harness() as h:
            events = h.run('AFFILIATE_INTERNET_NAME', 'ads.google.com')
        text = f"Steven Black Hosts Blocklist [ads.google.com]\n<SFURL>{URL}</SFURL>"
        self.assertEqual([
            ('MALICIOUS_AFFILIATE_INTERNET_NAME', text),
            ('BLACKLISTED_AFFILIATE_INTERNET_NAME', text),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_blocked_host_is_case_insensitive(self):
        with self.harness() as h:
            events = h.run('INTERNET_NAME', 'DoubleClick.net')
        self.assertEqual(['MALICIOUS_INTERNET_NAME', 'BLACKLISTED_INTERNET_NAME'], [e.eventType for e in events])

    def test_handleEvent_entry_with_inline_comment(self):
        with self.harness() as h:
            events = h.run('CO_HOSTED_SITE', 'docs.pipenv.org')
        self.assertEqual(['MALICIOUS_COHOST', 'BLACKLISTED_COHOST'], [e.eventType for e in events])

    def test_handleEvent_header_and_commented_entries_are_not_blocked(self):
        with self.harness() as h:
            events = []
            for host in ['localhost', 'broadcasthost', 'auto.search.msn.com', 'mistyped', 'example.com', 'spiderfoot.net']:
                events += h.run('INTERNET_NAME', host)
        self.assertEqual([], events)
        self.assertFalse(h.module.errorState)

    def test_handleEvent_list_is_fetched_and_parsed_once(self):
        with self.harness() as h:
            h.run('INTERNET_NAME', 'spiderfoot.net')
            h.run('INTERNET_NAME', 'ads.google.com')
            self.assertEqual(1, len(h.requests))
            self.assertEqual(HOSTS, h.cache['stevenblack_hosts'])

    def test_handleEvent_affiliates_disabled(self):
        with self.harness(opts={'checkaffiliates': False}) as h:
            events = h.run('AFFILIATE_INTERNET_NAME', 'ads.google.com')
        self.assertEqual([], events)
        self.assertEqual([], h.requests)

    def test_handleEvent_http_error_sets_errorState(self):
        with self.harness(text='', code=404) as h:
            events = h.run('INTERNET_NAME', 'ads.google.com')
            h.run('INTERNET_NAME', 'doubleclick.net')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(1, len(h.requests))

    def test_handleEvent_unreachable_sets_errorState(self):
        with ModuleHarness(sfp_stevenblack_hosts, self.default_options, opts=OPTS) as h:
            events = h.run('INTERNET_NAME', 'ads.google.com')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_unexpected_page_is_not_cached_and_sets_errorState(self):
        with self.harness(text='<html><body>429: Too Many Requests</body></html>') as h:
            events = h.run('INTERNET_NAME', 'ads.google.com')
            h.run('INTERNET_NAME', 'doubleclick.net')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertNotIn('stevenblack_hosts', h.cache)
        self.assertEqual(1, len(h.requests))
