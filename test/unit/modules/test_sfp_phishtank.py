# Fixtures (test/unit/modules/fixtures/sfp_phishtank/):
#   online-valid.csv  real GET https://data.phishtank.com/data/online-valid.csv (302 to a signed
#                     cdn.phishtank.com URL), 2026-11-29, trimmed to the header, the six newest rows and four
#                     older rows with a quoted target, a quoted URL containing commas, an IPv6 literal host and
#                     an explicit :443 port
import unittest

from modules.sfp_phishtank import sfp_phishtank
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

FEED = r'^https://data\.phishtank\.com/data/online-valid\.csv$'


def detail(phish_id):
    return f'<SFURL>https://www.phishtank.com/phish_detail.php?phish_id={phish_id}</SFURL>'


class TestModulePhishtank(unittest.TestCase):

    def test_opts(self):
        module = sfp_phishtank()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_phishtank()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_phishtank()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_phishtank()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        h = ModuleHarness(sfp_phishtank, self.default_options, opts={**self.default_options, **opts},
                          target_value='spiderfoot.net', target_type='INTERNET_NAME')
        h.route(FEED, text=fixture_text('sfp_phishtank/online-valid.csv'))
        return h

    def test_handleEvent_listed_host(self):
        with self.harness() as h:
            events = h.run('INTERNET_NAME', 'www.dashboardkraken.com')

            text = f'PhishTank [www.dashboardkraken.com]\n{detail(9566792)}'
            self.assertEqual([('MALICIOUS_INTERNET_NAME', text), ('BLACKLISTED_INTERNET_NAME', text)],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual('www.dashboardkraken.com', events[0].sourceEvent.data)
            self.assertEqual('SpiderFoot', h.requests[0]['useragent'])

    def test_handleEvent_host_with_port_and_quoted_rows(self):
        with self.harness() as h:
            h.run('INTERNET_NAME', 'iostart-ledgre-cdn.wixstudio.com')
            # The quoted URL with commas in the fixture is on rebrand.ly, a link shortener: it is
            # parsed, but a shortener's own host name is never reported (see the multi-tenant test).
            h.run('AFFILIATE_INTERNET_NAME', 'rebrand.ly')
            h.run('CO_HOSTED_SITE', 'fudgealcove.live')

            self.assertEqual([f'PhishTank [iostart-ledgre-cdn.wixstudio.com]\n{detail(9467359)}'],
                             h.data('MALICIOUS_INTERNET_NAME'))
            self.assertEqual([], h.data('MALICIOUS_AFFILIATE_INTERNET_NAME') + h.data('BLACKLISTED_AFFILIATE_INTERNET_NAME'))
            self.assertEqual([f'PhishTank [fudgealcove.live]\n{detail(9566539)}'], h.data('MALICIOUS_COHOST'))
            self.assertEqual([f'PhishTank [fudgealcove.live]\n{detail(9566539)}'], h.data('BLACKLISTED_COHOST'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_substrings_and_parents_do_not_match(self):
        # The old parser matched any host *containing* the target, e.g. "kraken.com" in
        # "www.dashboardkraken.com" and "co.za" in "welshmore.co.za".
        with self.harness() as h:
            for host in ['kraken.com', 'dashboardkraken.com', 'co.za', 'bm521.cc', 'allegro', 'phishtank.com']:
                self.assertEqual([], h.run('INTERNET_NAME', host))
            self.assertFalse(h.module.errorState)

    def test_parseBlacklist_columns(self):
        with self.harness() as h:
            hosts = h.module.parseBlacklist(fixture_text('sfp_phishtank/online-valid.csv'))

            self.assertEqual('9566786', hosts['allegro-lokalnie.iuj772.sbs'])
            # IP literal hosts (here an IPv6 one) are not host names; the module only checks host names
            self.assertNotIn('0000:0000:0000:0000:0000:ffff:d93c:eda6', hosts)
            self.assertNotIn('url', hosts)
            # rebrand.ly (a quoted URL containing commas) is a multi-tenant link shortener
            self.assertNotIn('rebrand.ly', hosts)
            self.assertEqual(8, len(hosts))

    def test_handleEvent_fetch_failure_sets_errorState(self):
        for code, body in [(403, 'Forbidden'), (200, None), (200, '')]:
            with self.subTest(code=code, body=body), ModuleHarness(sfp_phishtank, self.default_options,
                                                                    opts=self.default_options) as h:
                h.route(FEED, text=body, code=code)

                self.assertEqual([], h.run('INTERNET_NAME', 'www.dashboardkraken.com'))
                self.assertTrue(h.module.errorState)
                self.assertEqual([], h.run('INTERNET_NAME', 'welshmore.co.za'))
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_disabled_checks_make_no_requests(self):
        with self.harness(checkaffiliates=False, checkcohosts=False) as h:
            self.assertEqual([], h.run('AFFILIATE_INTERNET_NAME', 'allegro-lokalnie.bm521.cc'))
            self.assertEqual([], h.run('CO_HOSTED_SITE', 'fudgealcove.live'))
            self.assertEqual([], h.requests)

    def test_parseBlacklist_keeps_newest_phish_per_host(self):
        # The dump is mostly newest-first but not strictly (532 inversions in the 2026-11-29 file).
        with self.harness() as h:
            hosts = h.module.parseBlacklist('\n'.join([
                'phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target',
                '9500001,https://docs.example.com/a,x,t,yes,t,yes,Other',
                '9566801,https://docs.example.com/b,x,t,yes,t,yes,Other',
                '9400001,https://docs.example.com/c,x,t,yes,t,yes,Other',
            ]))
            self.assertEqual({'docs.example.com': '9566801'}, hosts)

    def test_parseBlacklist_quoted_url_with_commas(self):
        with self.harness() as h:
            hosts = h.module.parseBlacklist('\n'.join([
                'phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target',
                '9565843,"https://phish.example.com/x?a=b,c,",x,t,yes,t,yes,',
            ]))
            self.assertEqual({'phish.example.com': '9565843'}, hosts)

    def test_multi_tenant_hosts_are_never_reported(self):
        # Shapes that recur in the dump: forms, shared documents, shorteners, QR redirectors and file
        # shares on a platform's own host name. A tenant's own subdomain (*.github.io) still counts.
        rows = [
            'phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target',
            '9566001,https://docs.google.com/forms/d/e/1FAIpQLSf/viewform,x,t,yes,t,yes,Other',
            '9566002,https://sites.google.com/view/secure-login-1,x,t,yes,t,yes,Other',
            '9566003,https://bit.ly/3AbCdEf,x,t,yes,t,yes,Other',
            '9566004,https://qrco.de/bfAbCd,x,t,yes,t,yes,Other',
            '9566005,https://www.dropbox.com/scl/fi/abc/invoice.html,x,t,yes,t,yes,Other',
            '9566006,https://T.CO/AbCdEf,x,t,yes,t,yes,Other',
            '9566007,https://login-check.github.io/,x,t,yes,t,yes,Other',
        ]
        with self.harness() as h:
            self.assertEqual({'login-check.github.io': '9566007'}, h.module.parseBlacklist('\n'.join(rows)))

        with ModuleHarness(sfp_phishtank, self.default_options, opts=self.default_options) as h:
            h.route(FEED, text='\n'.join(rows))
            for host in ('docs.google.com', 'sites.google.com', 'bit.ly', 'qrco.de', 'www.dropbox.com', 'dropbox.com', 't.co'):
                self.assertEqual([], h.run('AFFILIATE_INTERNET_NAME', host))
            self.assertEqual(2, len(h.run('INTERNET_NAME', 'login-check.github.io')))
            self.assertFalse(h.module.errorState)

        # A download whose rows are all multi-tenant hosts flags nothing, but it is not an error
        # page: it is cached and kept for the scan.
        shared = '\n'.join(rows[:3])
        with ModuleHarness(sfp_phishtank, self.default_options, opts=self.default_options) as h:
            h.route(FEED, text=shared)
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertEqual([], h.run('INTERNET_NAME', 'docs.google.com'))
            self.assertFalse(h.module.errorState)
            self.assertEqual(shared, h.cache['phishtank'])
            self.assertEqual(1, len(h.requests))
        with ModuleHarness(sfp_phishtank, self.default_options, opts=self.default_options) as h:
            h.cache['phishtank'] = shared
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertEqual([], h.requests)
            self.assertFalse(h.module.errorState)

    def test_handleEvent_download_is_parsed_once_per_scan(self):
        with self.harness() as h:
            calls = []
            parse = h.module.parseBlacklist
            h.module.parseBlacklist = lambda data: calls.append(1) or parse(data)

            h.run('INTERNET_NAME', 'www.dashboardkraken.com')
            h.run('INTERNET_NAME', 'welshmore.co.za')
            h.run('INTERNET_NAME', 'spiderfoot.net')

            self.assertEqual(2, len(h.emitted('MALICIOUS_INTERNET_NAME')))
            self.assertEqual(1, len(calls))
            self.assertEqual(1, len(h.requests))
            self.assertIn('phishtank', h.cache)

    def test_handleEvent_cached_download_is_used(self):
        with self.harness() as h:
            h.cache['phishtank'] = fixture_text('sfp_phishtank/online-valid.csv')
            self.assertEqual(2, len(h.run('INTERNET_NAME', 'welshmore.co.za')))
            self.assertEqual([], h.requests)

    def test_handleEvent_download_without_rows_sets_errorState(self):
        # e.g. a CDN error page served with 200
        for body in ['<html><body>Service unavailable</body></html>',
                     'phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n']:
            with self.subTest(body=body), ModuleHarness(sfp_phishtank, self.default_options,
                                                         opts=self.default_options) as h:
                h.route(FEED, text=body)

                self.assertEqual([], h.run('INTERNET_NAME', 'www.dashboardkraken.com'))
                self.assertTrue(h.module.errorState)
                self.assertNotIn('phishtank', h.cache)

    def test_handleEvent_cached_copy_without_rows_is_downloaded_again(self):
        with self.harness() as h:
            h.cache['phishtank'] = 'phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n'
            self.assertEqual(2, len(h.run('INTERNET_NAME', 'welshmore.co.za')))
            self.assertEqual(1, len(h.requests))
