# Fixtures (test/unit/modules/fixtures/sfp_similar/), captured 2026-11-29:
#   public_suffix_list.dat - trimmed excerpt of https://publicsuffix.org/list/public_suffix_list.dat
#   google.com.json        - A/AAAA answers (dnspython, system resolver) for typo
#                            domains of google.com; goggle.com and goigle.com (and
#                            their www hosts) were queried and did not resolve
import unittest

from modules.sfp_similar import sfp_similar
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

TLDS = fixture_text('sfp_similar/public_suffix_list.dat').splitlines()


class TestModuleSimilar(unittest.TestCase):

    def test_opts(self):
        module = sfp_similar()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_similar()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_similar()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_similar()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target='google.com', **opts):
        h = ModuleHarness(sfp_similar, self.default_options,
                          opts={**self.default_options, '_internettlds': TLDS, **opts},
                          target_value=target, target_type='INTERNET_NAME')
        for kind, answers in fixture_json('sfp_similar/google.com.json').items():
            for host, addrs in answers.items():
                h.dns_answer(kind, host, addrs)
        return h

    def test_handleEvent_reports_resolving_typo_domains(self):
        with self.harness() as h:
            events = h.run('DOMAIN_NAME', 'google.com')
            self.assertCountEqual(
                ['gooogle.com', 'g0ogle.com', 'gpogle.com', 'ggoogle.com', 'googlee.com',
                 # omission and transposition, added 2026-11-29
                 'gogle.com', 'googel.com', 'goolge.com'],
                h.data('SIMILARDOMAIN'))
            self.assertEqual({'SIMILARDOMAIN'}, h.types())
            self.assertTrue(all(e.sourceEvent.data == 'google.com' for e in events))

    def test_permutations_have_no_duplicates_or_the_keyword(self):
        perms = sfp_similar.permutations('google')
        self.assertEqual(len(perms), len(set(perms)))
        self.assertNotIn('google', perms)
        # "gooogle" comes from doubling either "o" and used to be reported twice
        self.assertEqual(1, perms.count('gooogle'))

    def test_permutations_after_characters_without_neighbours(self):
        perms = sfp_similar.permutations('my-site')
        # "-" has no near characters; it used to shift every later replacement left.
        self.assertIn('my-aite', perms)
        self.assertIn('my-sitw', perms)
        self.assertNotIn('myasite', perms)  # what the shifted replacement produced
        self.assertFalse([p for p in perms if p.startswith('-') or p.endswith('-')])

    def test_handleEvent_wildcard_tld_is_skipped(self):
        with self.harness(target='spiderfoot.ws') as h:
            h.sf.resolveHost = lambda host: ['64.70.19.203'] if host.endswith('.ws') else []
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.ws'))

    def test_handleEvent_nothing_resolves(self):
        with self.harness(target='spiderfoot.net') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))

    def test_handleEvent_keyword_searched_once(self):
        with self.harness() as h:
            h.run('DOMAIN_NAME', 'google.com')
            n = len(h.emitted())
            self.assertEqual([], h.run('DOMAIN_NAME', 'google.com'))
            self.assertEqual(n, len(h.emitted()))

    def test_handleEvent_stops_when_the_scan_is_aborted(self):
        with self.harness() as h:
            looked_up = []
            resolve = h.sf.resolveHost

            def tracking_resolveHost(host):
                looked_up.append(host)
                return resolve(host)

            h.sf.resolveHost = tracking_resolveHost
            h.module.checkForStop = lambda: True
            self.assertEqual([], h.run('DOMAIN_NAME', 'google.com'))
            # Only checkDnsWildcard's random name under .com was looked up.
            self.assertEqual(1, len(looked_up))
