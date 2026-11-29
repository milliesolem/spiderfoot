# Fixtures (test/unit/modules/fixtures/sfp_dnsbrute/), A/AAAA answers captured
# with dnspython against the system resolver on 2026-11-29:
#   python.org.json             - common sub-domains of python.org from
#                                 spiderfoot/dicts/subdomains.txt; ftp, git and
#                                 dev were queried and had no address records
#   alt.aspmx.l.google.com.json - numbered variants of Google's MX hosts; alt,
#                                 alt1..alt5, alt01 and alt-1 were queried, the
#                                 other suffixes the module tries are treated
#                                 as unresolved
import unittest

from modules.sfp_dnsbrute import sfp_dnsbrute
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

PYTHON_ORG_HOSTS = [
    'www.python.org', 'docs.python.org', 'mail.python.org', 'wiki.python.org',
    'bugs.python.org', 'blog.python.org', 'status.python.org', 'test.python.org',
]


def load_dns(h, fixture):
    for kind, answers in fixture_json(fixture).items():
        for host, addrs in answers.items():
            h.dns_answer(kind, host, addrs)


class TestModuleDnsBrute(unittest.TestCase):

    def test_opts(self):
        module = sfp_dnsbrute()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_dnsbrute()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_dnsbrute()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_dnsbrute()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target='python.org', **opts):
        return ModuleHarness(sfp_dnsbrute, self.default_options, opts=opts,
                             target_value=target, target_type='INTERNET_NAME')

    def test_setup_loads_bundled_wordlists(self):
        with self.harness() as h:
            self.assertGreater(len(h.module.sublist), 700)
            self.assertIn('www', h.module.sublist)
            self.assertNotIn('', h.module.sublist)

        with self.harness(commons=False, top10000=True) as h:
            self.assertGreater(len(h.module.sublist), 9000)

    def test_handleEvent_domain_reports_resolving_common_names(self):
        with self.harness() as h:
            load_dns(h, 'sfp_dnsbrute/python.org.json')
            events = h.run('DOMAIN_NAME', 'python.org')

            self.assertEqual({'INTERNET_NAME'}, {e.eventType for e in events})
            self.assertCountEqual(PYTHON_ORG_HOSTS, h.data('INTERNET_NAME'))
            self.assertTrue(all(e.sourceEvent.data == 'python.org' for e in events))
            self.assertNotIn('ftp.python.org', h.data('INTERNET_NAME'))
            self.assertEqual([], h.requests)

    def test_handleEvent_names_on_batch_boundaries_are_not_dropped(self):
        # With _maxthreads=2 the old loop flushed a batch of three names and
        # silently dropped the name that triggered every flush.
        with self.harness(_maxthreads=2) as h:
            h.module.sublist = {s: True for s in ['www', 'docs', 'mail', 'wiki', 'bugs', 'blog', 'ftp']}
            load_dns(h, 'sfp_dnsbrute/python.org.json')
            h.run('DOMAIN_NAME', 'python.org')

            self.assertEqual(['www.python.org', 'docs.python.org', 'mail.python.org',
                              'wiki.python.org', 'bugs.python.org', 'blog.python.org'],
                             h.data('INTERNET_NAME'))

    def test_handleEvent_wildcard_domain_is_skipped(self):
        with self.harness() as h:
            # Every name resolves under a wildcard, including checkDnsWildcard's random one.
            h.sf.resolveHost = lambda host: ['151.101.0.223']
            self.assertEqual([], h.run('DOMAIN_NAME', 'python.org'))

    def test_handleEvent_number_suffixes_for_found_hosts(self):
        with self.harness(target='google.com', commons=False) as h:
            load_dns(h, 'sfp_dnsbrute/alt.aspmx.l.google.com.json')
            h.run('INTERNET_NAME', 'alt.aspmx.l.google.com')

            self.assertCountEqual(
                ['alt1.aspmx.l.google.com', 'alt2.aspmx.l.google.com', 'alt3.aspmx.l.google.com',
                 'alt4.aspmx.l.google.com', 'alt5.aspmx.l.google.com', 'alt01.aspmx.l.google.com',
                 'alt-1.aspmx.l.google.com'],
                h.data('INTERNET_NAME'))

    def test_handleEvent_number_suffixes_disabled(self):
        with self.harness(target='google.com', commons=False, numbersuffix=False) as h:
            load_dns(h, 'sfp_dnsbrute/alt.aspmx.l.google.com.json')
            self.assertEqual([], h.run('INTERNET_NAME', 'alt.aspmx.l.google.com'))

    def test_handleEvent_nothing_resolves(self):
        with self.harness() as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'python.org'))

    def test_handleEvent_ignores_own_events_and_duplicates(self):
        with self.harness() as h:
            load_dns(h, 'sfp_dnsbrute/python.org.json')
            h.module.handleEvent(h.event('DOMAIN_NAME', 'python.org', module='sfp_dnsbrute'))
            self.assertEqual([], h.emitted())

            h.run('DOMAIN_NAME', 'python.org')
            first = len(h.emitted())
            self.assertEqual([], h.run('DOMAIN_NAME', 'python.org'))
            self.assertEqual(first, len(h.emitted()))

    def test_handleEvent_domain_other_than_target_is_ignored(self):
        with self.harness() as h:
            load_dns(h, 'sfp_dnsbrute/python.org.json')
            self.assertEqual([], h.run('DOMAIN_NAME', 'pypi.org'))

    def test_handleEvent_number_suffixes_skip_unqualified_names(self):
        # A bare label used to raise ValueError when split into host and domain.
        with self.harness(target='google.com', commons=False) as h:
            self.assertEqual([], h.run('INTERNET_NAME', 'localhost'))
