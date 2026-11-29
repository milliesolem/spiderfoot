# Fixtures (test/unit/modules/fixtures/sfp_tldsearch/), captured 2026-11-29:
#   public_suffix_list.dat - trimmed excerpt of https://publicsuffix.org/list/public_suffix_list.dat
#   spiderfoot.json        - A/AAAA answers for spiderfoot.<tld> (dnspython, system
#                            resolver); .org, .de, .info, .biz and .com.tr had none.
#                            .ws answers every name (wildcard at the TLD), so
#                            spiderfoot.ws resolved too.
import unittest

from modules.sfp_tldsearch import sfp_tldsearch
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

TLDS = fixture_text('sfp_tldsearch/public_suffix_list.dat').splitlines()
DNS = fixture_json('sfp_tldsearch/spiderfoot.json')


class TestModuleTldsearch(unittest.TestCase):

    def test_opts(self):
        module = sfp_tldsearch()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tldsearch()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tldsearch()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tldsearch()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        h = ModuleHarness(sfp_tldsearch, self.default_options,
                          opts={**self.default_options, '_internettlds': TLDS, **opts},
                          target_value='spiderfoot.net', target_type='INTERNET_NAME')
        for kind, answers in DNS.items():
            for host, addrs in answers.items():
                h.dns_answer(kind, host, addrs)
        self.queried = []
        answers_a = dict(DNS['A'])

        def resolveHost(host):
            self.queried.append(host)
            if host.endswith('.ws'):
                return ['64.70.19.203']
            return list(answers_a.get(host, []))

        h.sf.resolveHost = resolveHost
        return h

    def test_handleEvent_reports_keyword_on_other_tlds(self):
        with self.harness() as h:
            events = h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual(['spiderfoot.com', 'spiderfoot.io', 'spiderfoot.co.uk'], h.data('SIMILARDOMAIN'))
            self.assertEqual({'SIMILARDOMAIN'}, h.types())
            self.assertTrue(all(e.sourceEvent.data == 'spiderfoot.net' for e in events))
            # The wildcard check of .ws resolved a random name, so .ws was never tried.
            self.assertNotIn('spiderfoot.ws', self.queried)
            # Comments, wildcard/exception rules and in-addr.arpa are not TLDs to try.
            self.assertFalse([q for q in self.queried if '*' in q or '!' in q or q.endswith('in-addr.arpa')])

    def test_handleEvent_wildcard_tlds_included_when_not_skipped(self):
        with self.harness(skipwildcards=False) as h:
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual(['spiderfoot.com', 'spiderfoot.io', 'spiderfoot.co.uk', 'spiderfoot.ws'],
                             h.data('SIMILARDOMAIN'))

    def test_handleEvent_tlds_on_batch_boundaries_are_not_dropped(self):
        with self.harness(_maxthreads=2) as h:
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual(['spiderfoot.com', 'spiderfoot.io', 'spiderfoot.co.uk'], h.data('SIMILARDOMAIN'))

    def test_handleEvent_activeonly_requires_content(self):
        with self.harness(activeonly=True) as h:
            h.route(r'^http://spiderfoot\.com$', text='<html><title>spiderfoot.com</title></html>')
            h.route(r'^http://spiderfoot\.co\.uk$', text='<html>parked</html>')
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual(['spiderfoot.com', 'spiderfoot.co.uk'], h.data('SIMILARDOMAIN'))
            self.assertIn('http://spiderfoot.io', h.unmatched)

    def test_handleEvent_nothing_resolves(self):
        with self.harness() as h:
            h.sf.resolveHost = lambda host: []
            h.sf.resolveHost6 = lambda host: []
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))

    def test_handleEvent_keyword_searched_once(self):
        with self.harness() as h:
            h.run('INTERNET_NAME', 'spiderfoot.net')
            n = len(self.queried)
            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))
            self.assertEqual(n, len(self.queried))
