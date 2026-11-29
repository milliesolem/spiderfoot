# Fixtures (test/unit/modules/fixtures/sfp_vxvault/):
#   URL_List.txt  real GET http://vxvault.net/URL_List.php, 2026-11-29, trimmed to its header, first six links,
#                 three links with ports or a domain host, and the closing </pre>; CRLF line endings kept as served
import unittest

from modules.sfp_vxvault import sfp_vxvault
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_path

LIST = r'^http://vxvault\.net/URL_List\.php$'
SFURL = '<SFURL>http://vxvault.net/URL_List.php</SFURL>'


def url_list():
    # read bytes: fixture_text() would fold the CRLF line endings the site serves
    return fixture_path('sfp_vxvault/URL_List.txt').read_bytes().decode('utf-8')


class TestModuleVxvault(unittest.TestCase):

    def test_opts(self):
        module = sfp_vxvault()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_vxvault()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_vxvault()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_vxvault()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        h = ModuleHarness(sfp_vxvault, self.default_options, opts={**self.default_options, **opts},
                          target_value='spiderfoot.net', target_type='INTERNET_NAME')
        h.route(LIST, text=url_list())
        return h

    def test_parseBlacklist(self):
        with self.harness() as h:
            self.assertIn('\r\n', url_list())
            # github.com is in the list for a release file someone uploaded there: a multi-tenant host.
            self.assertEqual({'2.27.61.69', '95.155.151.113', '94.156.152.234', '151.242.30.51',
                              '140.233.190.47', '85.215.159.4', 'filter.trueddns.com', 'kokorostore.it'},
                             h.module.parseBlacklist(url_list()))

    def test_multi_tenant_hosts_are_never_reported(self):
        with self.harness() as h:
            self.assertIn('https://github.com/', url_list())
            for host in ('github.com', 'www.github.com'):
                self.assertEqual([], h.run('AFFILIATE_INTERNET_NAME', host))
                self.assertEqual([], h.run('INTERNET_NAME', host))
            self.assertEqual(['cdn.trojan.example'], sorted(h.module.parseBlacklist('\r\n'.join([
                'http://cdn.discordapp.com/attachments/1/2/payload.exe',
                'https://raw.githubusercontent.com/someone/x/main/payload.ps1',
                'https://www.dropbox.com/s/abc/payload.zip?dl=1',
                'http://cdn.trojan.example:8080/payload.exe',
            ]))))
            self.assertFalse(h.module.errorState)

    def test_list_of_only_multi_tenant_hosts_is_not_an_error(self):
        # The list holds only 100 links; when every one is on a shared platform it flags nothing,
        # but it is not an error page: it is cached and kept for the scan.
        shared = '<pre>\r\nhttps://github.com/someone/x/releases/download/v1/payload.exe\r\n' \
                 'http://cdn.discordapp.com/attachments/1/2/payload.exe\r\n</pre>\r\n'
        with ModuleHarness(sfp_vxvault, self.default_options, opts=self.default_options) as h:
            h.route(LIST, text=shared)
            self.assertEqual([], h.run('IP_ADDRESS', '2.27.61.69'))
            self.assertEqual([], h.run('INTERNET_NAME', 'github.com'))
            self.assertFalse(h.module.errorState)
            self.assertEqual(shared, h.cache['vxvault'])
            self.assertEqual(1, len(h.requests))
        with self.harness() as h:
            h.cache['vxvault'] = shared
            self.assertEqual([], h.run('IP_ADDRESS', '2.27.61.69'))
            self.assertEqual([], h.requests)
            self.assertFalse(h.module.errorState)

    def test_handleEvent_listed_ip(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '2.27.61.69')

            self.assertEqual([('MALICIOUS_IPADDR', f'VXVault Malicious URL List [2.27.61.69]\n{SFURL}')],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual('2.27.61.69', events[0].sourceEvent.data)

    def test_handleEvent_hosts_behind_ports_are_listed(self):
        # The old parser kept "85.215.159.4:11029" as the host, so these never matched.
        with self.harness() as h:
            h.run('IP_ADDRESS', '85.215.159.4')
            h.run('INTERNET_NAME', 'filter.trueddns.com')

            self.assertEqual([f'VXVault Malicious URL List [85.215.159.4]\n{SFURL}'], h.data('MALICIOUS_IPADDR'))
            self.assertEqual([f'VXVault Malicious URL List [filter.trueddns.com]\n{SFURL}'],
                             h.data('MALICIOUS_INTERNET_NAME'))

    def test_handleEvent_affiliates_and_cohosts(self):
        with self.harness() as h:
            h.run('AFFILIATE_IPADDR', '94.156.152.234')
            h.run('AFFILIATE_INTERNET_NAME', 'KokoroStore.it')
            h.run('CO_HOSTED_SITE', 'filter.trueddns.com')

            self.assertEqual([f'VXVault Malicious URL List [94.156.152.234]\n{SFURL}'],
                             h.data('MALICIOUS_AFFILIATE_IPADDR'))
            self.assertEqual([f'VXVault Malicious URL List [KokoroStore.it]\n{SFURL}'],
                             h.data('MALICIOUS_AFFILIATE_INTERNET_NAME'))
            self.assertEqual([f'VXVault Malicious URL List [filter.trueddns.com]\n{SFURL}'], h.data('MALICIOUS_COHOST'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_ipv6_host_in_other_notation(self):
        with ModuleHarness(sfp_vxvault, self.default_options, opts=self.default_options) as h:
            h.route(LIST, text='<pre>\r\nhttp://[2001:DB8::10]:8080/x.exe\r\n</pre>\r\n')
            events = h.run('IPV6_ADDRESS', '2001:0db8:0000:0000:0000:0000:0000:0010')

            self.assertEqual(['MALICIOUS_IPADDR'], [e.eventType for e in events])

    def test_handleEvent_unlisted_emits_nothing(self):
        with self.harness() as h:
            for etype, data in [('IP_ADDRESS', '8.8.8.8'), ('INTERNET_NAME', 'trueddns.com'),
                                ('INTERNET_NAME', 'vxvault.net'), ('IPV6_ADDRESS', '2001:4860:4860::8888')]:
                self.assertEqual([], h.run(etype, data))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_fetch_failure_sets_errorState(self):
        for code, body in [(500, 'error'), (200, None), (200, '')]:
            with self.subTest(code=code, body=body), ModuleHarness(sfp_vxvault, self.default_options,
                                                                    opts=self.default_options) as h:
                h.route(LIST, text=body, code=code)

                self.assertEqual([], h.run('IP_ADDRESS', '2.27.61.69'))
                self.assertTrue(h.module.errorState)
                self.assertEqual([], h.run('IP_ADDRESS', '95.155.151.113'))
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_disabled_checks_make_no_requests(self):
        with self.harness(checkaffiliates=False, checkcohosts=False) as h:
            for etype, data in [('AFFILIATE_IPADDR', '94.156.152.234'), ('AFFILIATE_INTERNET_NAME', 'kokorostore.it'),
                                ('CO_HOSTED_SITE', 'filter.trueddns.com')]:
                self.assertEqual([], h.run(etype, data))
            self.assertEqual([], h.requests)

    def test_handleEvent_list_without_urls_sets_errorState(self):
        with ModuleHarness(sfp_vxvault, self.default_options, opts=self.default_options) as h:
            h.route(LIST, text='<html><head><title>503 Service Unavailable</title></head></html>')

            self.assertEqual([], h.run('IP_ADDRESS', '2.27.61.69'))
            self.assertTrue(h.module.errorState)
            self.assertNotIn('vxvault', h.cache)

    def test_handleEvent_list_is_fetched_and_parsed_once(self):
        with self.harness() as h:
            calls = []
            parse = h.module.parseBlacklist
            h.module.parseBlacklist = lambda data: calls.append(1) or parse(data)

            h.run('IP_ADDRESS', '2.27.61.69')
            h.run('INTERNET_NAME', 'kokorostore.it')
            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual(['VXVault Malicious URL List [2.27.61.69]\n' + SFURL], h.data('MALICIOUS_IPADDR'))
            self.assertEqual(1, len(h.data('MALICIOUS_INTERNET_NAME')))
            self.assertEqual(1, len(calls))
            self.assertEqual(1, len(h.requests))
            self.assertEqual(url_list(), h.cache['vxvault'])

    def test_handleEvent_uses_cached_list(self):
        with self.harness() as h:
            h.cache['vxvault'] = '<pre>\r\nhttp://198.51.100.7:8080/a.exe\r\n</pre>\r\n'
            self.assertEqual(['MALICIOUS_IPADDR'], [e.eventType for e in h.run('IP_ADDRESS', '198.51.100.7')])
            self.assertEqual([], h.requests)

    def test_handleEvent_cached_copy_without_urls_is_downloaded_again(self):
        with self.harness() as h:
            h.cache['vxvault'] = '<pre>\r\n</pre>\r\n'
            self.assertEqual(1, len(h.run('IP_ADDRESS', '2.27.61.69')))
            self.assertEqual(1, len(h.requests))
