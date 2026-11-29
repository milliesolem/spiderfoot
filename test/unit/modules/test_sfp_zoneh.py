# Fixtures (test/unit/modules/fixtures/sfp_zoneh/):
#   specialdefacements_2026-08-30.xml  https://www.zone-h.org/rss/specialdefacements as archived by the Wayback
#                                      Machine on 2026-08-30 (web.archive.org/web/20260830163812id_/...), trimmed
#                                      to five items
#   specialdefacements_2026-11-29.xml  the same feed fetched live on 2026-11-29, trimmed to two items; that day it
#                                      only listed items from November 2015
#   defacements_removed.txt            real body of https://www.zone-h.org/rss/defacements, captured 2026-11-29
import unittest

from modules.sfp_zoneh import sfp_zoneh
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

FEED = r'^https://www\.zone-h\.org/rss/specialdefacements$'


class TestModuleZoneh(unittest.TestCase):

    def test_opts(self):
        module = sfp_zoneh()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_zoneh()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_zoneh()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_zoneh()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_zoneh, self.default_options, opts={**self.default_options, **opts},
                             target_value='df.gov.br', target_type='INTERNET_NAME')

    def test_handleEvent_exact_host_matches_emit_defacements(self):
        with self.harness() as h:
            h.route(FEED, text=fixture_text('sfp_zoneh/specialdefacements_2026-08-30.xml'), times=1)

            h.run('INTERNET_NAME', 'jucis.df.gov.br')
            h.run('INTERNET_NAME', 'df.gov.br')  # parent of defaced hosts: no match
            h.run('INTERNET_NAME', 'gov.br')
            h.run('CO_HOSTED_SITE', 'MDA.gos.pk')
            h.run('AFFILIATE_INTERNET_NAME', 'cma.gov.lb')
            h.run('AFFILIATE_INTERNET_NAME', 'gnosallsurgery.nhs.uk')  # only www. was defaced

            self.assertEqual(1, len(h.requests))  # the feed is cached between events
            self.assertEqual(['https://jucis.df.gov.br/pwnd.html\n<SFURL>http://www.zone-h.org/mirror/id/42838236</SFURL>'],
                             h.data('DEFACED_INTERNET_NAME'))
            self.assertEqual(['https://mda.gos.pk\n<SFURL>http://www.zone-h.org/mirror/id/42831333</SFURL>'],
                             h.data('DEFACED_COHOST'))
            self.assertEqual(['http://cma.gov.lb/index.htm\n<SFURL>http://www.zone-h.org/mirror/id/24633252</SFURL>'],
                             h.data('DEFACED_AFFILIATE_INTERNET_NAME'))
            self.assertEqual({'DEFACED_INTERNET_NAME', 'DEFACED_COHOST', 'DEFACED_AFFILIATE_INTERNET_NAME'}, h.types())

    def test_handleEvent_live_feed_shape_matches_with_query_strings(self):
        with self.harness() as h:
            h.route(FEED, text=fixture_text('sfp_zoneh/specialdefacements_2026-11-29.xml'))
            h.run('INTERNET_NAME', 'www.ptun-semarang.go.id')
            h.run('INTERNET_NAME', 'ufpa.br')
            self.assertEqual(1, len(h.data('DEFACED_INTERNET_NAME')))
            self.assertTrue(h.data('DEFACED_INTERNET_NAME')[0].startswith('http://www.ptun-semarang.go.id/v2/'))

    def test_handleEvent_options_skip_cohosts_and_affiliates(self):
        with self.harness(checkcohosts=False, checkaffiliates=False) as h:
            h.route(FEED, text=fixture_text('sfp_zoneh/specialdefacements_2026-08-30.xml'))
            h.run('CO_HOSTED_SITE', 'mda.gos.pk')
            h.run('AFFILIATE_INTERNET_NAME', 'cma.gov.lb')
            self.assertEqual([], h.requests)
            self.assertEqual([], h.emitted())

    def test_handleEvent_feed_without_items_emits_nothing(self):
        with self.harness() as h:
            h.route(FEED, text=fixture_text('sfp_zoneh/defacements_removed.txt'))
            h.run('INTERNET_NAME', 'jucis.df.gov.br')
            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)

    def test_handleEvent_unreachable_feed_sets_errorState(self):
        with self.harness() as h:
            h.run('INTERNET_NAME', 'jucis.df.gov.br')  # unrouted: no response
            h.run('INTERNET_NAME', 'egov.df.gov.br')
            self.assertEqual([], h.emitted())
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
