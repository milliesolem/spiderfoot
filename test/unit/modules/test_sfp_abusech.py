# Fixtures (test/unit/modules/fixtures/sfp_abusech/):
#   feodo_ipblocklist.txt    real GET https://feodotracker.abuse.ch/downloads/ipblocklist.txt, 2026-11-29
#   urlhaus_recent.csv       URLhaus recent.csv export; it needs an Auth-Key, so the rows are built from the
#                            "Url" schema example of https://abusech-docs.spamhaus.com/api-reference
#                            (id 3481371, http://117.206.17.116:45305/i, geenensp) in the column layout of
#                            the former keyless csv_recent export, 2026-11-29
#   urlhaus_invalid_key.json real reply of
#                            https://urlhaus-api.abuse.ch/v2/files/exports/<bad key>/recent.csv, 2026-11-29
import unittest

from modules.sfp_abusech import sfp_abusech
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

FEODO = r'^https://feodotracker\.abuse\.ch/downloads/ipblocklist\.txt$'
URLHAUS = r'^https://urlhaus-api\.abuse\.ch/v2/files/exports/[^/]+/recent\.csv$'


class TestModuleAbusech(unittest.TestCase):

    def test_opts(self):
        module = sfp_abusech()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_abusech()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_abusech()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_abusech()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_abusech, self.default_options,
                             opts={**self.default_options, 'api_key': 'k3y', **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def route_lists(self, h):
        h.route(FEODO, text=fixture_text('sfp_abusech/feodo_ipblocklist.txt'))
        h.route(URLHAUS, text=fixture_text('sfp_abusech/urlhaus_recent.csv'))

    def test_handleEvent_ip_on_feodo_tracker(self):
        with self.harness() as h:
            self.route_lists(h)

            events = h.run('IP_ADDRESS', '50.16.16.211')

            self.assertEqual(['MALICIOUS_IPADDR'], [e.eventType for e in events])
            self.assertEqual(['Abuse.ch Feodo Tracker [50.16.16.211]\n'
                              '<SFURL>https://feodotracker.abuse.ch/downloads/ipblocklist.txt</SFURL>'],
                             h.data('MALICIOUS_IPADDR'))
            self.assertEqual('50.16.16.211', events[0].sourceEvent.data)
            self.assertEqual([], h.unmatched)

    def test_handleEvent_ip_serving_malware_on_urlhaus(self):
        with self.harness() as h:
            self.route_lists(h)

            events = h.run('IP_ADDRESS', '117.206.17.116')

            self.assertEqual(['Abuse.ch URL Haus Blacklist [117.206.17.116]\n'
                              '<SFURL>https://urlhaus.abuse.ch/host/117.206.17.116/</SFURL>'],
                             [e.data for e in events])
            self.assertEqual({'MALICIOUS_IPADDR'}, h.types())

    def test_handleEvent_domain_on_urlhaus_does_not_leak_key(self):
        with self.harness(api_key='s3cret/key') as h:
            self.route_lists(h)

            events = h.run('INTERNET_NAME', 'cdn.malware-host.example')

            self.assertEqual(['MALICIOUS_INTERNET_NAME'], [e.eventType for e in events])
            self.assertEqual('Abuse.ch URL Haus Blacklist [cdn.malware-host.example]\n'
                             '<SFURL>https://urlhaus.abuse.ch/host/cdn.malware-host.example/</SFURL>',
                             events[0].data)
            self.assertNotIn('s3cret', events[0].data)
            # Domain events never need the Feodo IP list; the key is path-escaped and the request not logged.
            self.assertEqual(['https://urlhaus-api.abuse.ch/v2/files/exports/s3cret%2Fkey/recent.csv'], h.urls())
            self.assertTrue(h.requests[0]['noLog'])

    def test_handleEvent_cohost_and_affiliate_types(self):
        with self.harness() as h:
            self.route_lists(h)

            h.run('CO_HOSTED_SITE', 'CDN.malware-host.example')
            h.run('AFFILIATE_IPADDR', '162.243.103.246')

            self.assertEqual(['Abuse.ch URL Haus Blacklist [CDN.malware-host.example]\n'
                              '<SFURL>https://urlhaus.abuse.ch/host/cdn.malware-host.example/</SFURL>'],
                             h.data('MALICIOUS_COHOST'))
            self.assertEqual(['Abuse.ch Feodo Tracker [162.243.103.246]\n'
                              '<SFURL>https://feodotracker.abuse.ch/downloads/ipblocklist.txt</SFURL>'],
                             h.data('MALICIOUS_AFFILIATE_IPADDR'))

    def test_handleEvent_netblock_containing_feodo_c2(self):
        with self.harness() as h:
            self.route_lists(h)

            h.run('NETBLOCK_OWNER', '50.16.16.0/24')
            h.run('NETBLOCK_MEMBER', '178.62.3.0/24')

            self.assertEqual(['Abuse.ch Feodo Tracker [50.16.16.0/24]\n'
                              '<SFURL>https://feodotracker.abuse.ch/downloads/ipblocklist.txt</SFURL>'],
                             h.data('MALICIOUS_NETBLOCK'))
            self.assertEqual(1, len(h.data('MALICIOUS_SUBNET')))
            # Netblocks are only checked against Feodo Tracker.
            self.assertFalse(any('urlhaus' in u for u in h.urls()))

    def test_handleEvent_lists_are_fetched_once(self):
        with self.harness() as h:
            self.route_lists(h)

            for ip in ['8.8.8.8', '1.1.1.1', '50.16.16.211']:
                h.run('IP_ADDRESS', ip)

            self.assertEqual(2, len(h.requests))
            self.assertEqual(1, len(h.emitted()))

    def test_handleEvent_unlisted_hosts_emit_nothing(self):
        with self.harness() as h:
            self.route_lists(h)

            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            # The link back to URLhaus in each row must not count as a malware host.
            self.assertEqual([], h.run('INTERNET_NAME', 'urlhaus.abuse.ch'))
            self.assertFalse(h.module.errorState)

    def test_parseUrlHausBlacklist_extracts_hosts(self):
        with self.harness() as h:
            hosts = h.module.parseUrlHausBlacklist(fixture_text('sfp_abusech/urlhaus_recent.csv'))
            self.assertEqual({'117.206.17.116', 'cdn.malware-host.example', '2001:db8::5'}, hosts)
            self.assertEqual(set(), h.module.parseUrlHausBlacklist(''))
            self.assertEqual(set(), h.module.parseUrlHausBlacklist('# only comments\n#\n'))

    def test_handleEvent_multi_tenant_hosts_are_never_reported(self):
        # Malware on github.com, a Discord CDN or behind bit.ly is one tenant's upload; a
        # tenant's own subdomain (*.github.io) is the tenant's host and still counts.
        rows = '\n'.join(f'"{n}","2026-11-29 06:00:00","{url}","online","","malware_download","exe",'
                         f'"https://urlhaus.abuse.ch/url/{n}/","anonymous"' for n, url in enumerate([
                             'https://github.com/someone/tool/releases/download/v1/payload.exe',
                             'https://raw.githubusercontent.com/someone/tool/main/x.ps1',
                             'https://cdn.discordapp.com/attachments/1/2/setup.exe',
                             'http://WWW.Dropbox.com/s/abc/file.zip?dl=1',
                             'https://bit.ly/3xYz',
                             'https://someone.github.io/drop/x.exe',
                         ], start=1))
        with self.harness() as h:
            h.route(URLHAUS, text=fixture_text('sfp_abusech/urlhaus_recent.csv') + rows + '\n')
            for host in ['github.com', 'raw.githubusercontent.com', 'cdn.discordapp.com', 'www.dropbox.com', 'bit.ly']:
                self.assertEqual([], h.run('INTERNET_NAME', host), host)
                # Another spelling: the module skips data it has already checked, so the same
                # string again would come back empty whatever the list says.
                self.assertEqual([], h.run('CO_HOSTED_SITE', host.upper()), host)
            self.assertEqual(['MALICIOUS_COHOST'], [e.eventType for e in h.run('CO_HOSTED_SITE', 'Someone.GitHub.io')])
            self.assertEqual(['MALICIOUS_INTERNET_NAME'], [e.eventType for e in h.run('INTERNET_NAME', 'someone.github.io')])
            self.assertEqual(['MALICIOUS_INTERNET_NAME'], [e.eventType for e in h.run('INTERNET_NAME', 'cdn.malware-host.example')])
            self.assertEqual({'github.com', 'raw.githubusercontent.com', 'cdn.discordapp.com', 'www.dropbox.com', 'bit.ly'},
                             h.module.ignoredHosts)
            self.assertFalse(h.module.errorState)

    def test_parseUrlHausBlacklist_skips_multi_tenant_hosts(self):
        with self.harness() as h:
            csv = ('"1","x","https://docs.google.com/uc?id=1","online"\n'
                   '"2","x","https://gist.github.com/a/b/raw","online"\n'
                   '"3","x","http://[abc/broken","online"\n'
                   '"4","x","http://evil.example/x","online"\n')
            self.assertEqual({'evil.example'}, h.module.parseUrlHausBlacklist(csv))
            self.assertEqual({'docs.google.com', 'gist.github.com'}, h.module.ignoredHosts)

    def test_handleEvent_urlhaus_body_that_is_not_utf8(self):
        # fetchUrl returns bytes when the export does not decode as UTF-8; that must not crash the module.
        body = fixture_text('sfp_abusech/urlhaus_recent.csv').encode('utf-8') + b'\n"1","x","http://caf\xe9.example/"\n'
        with self.harness() as h:
            h.route(URLHAUS, resp=lambda url, kwargs: {'code': '200', 'status': None, 'headers': {},
                                                       'realurl': url, 'content': body})

            events = h.run('INTERNET_NAME', 'cdn.malware-host.example')

            self.assertEqual(['MALICIOUS_INTERNET_NAME'], [e.eventType for e in events])
            self.assertIsInstance(h.cache['abusech_urlhaus_recent'], str)

    def test_handleEvent_without_api_key_skips_urlhaus_only(self):
        with self.harness(api_key='') as h:
            self.route_lists(h)

            self.assertEqual([], h.run('INTERNET_NAME', 'cdn.malware-host.example'))
            h.run('IP_ADDRESS', '50.16.16.211')

            self.assertEqual([], [u for u in h.urls() if 'urlhaus' in u])
            self.assertEqual(1, len(h.data('MALICIOUS_IPADDR')))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_invalid_key_disables_urlhaus_but_keeps_feodo(self):
        with self.harness() as h:
            h.route(FEODO, text=fixture_text('sfp_abusech/feodo_ipblocklist.txt'))
            h.route(URLHAUS, text=fixture_text('sfp_abusech/urlhaus_invalid_key.json'), code=401)

            self.assertEqual([], h.run('INTERNET_NAME', 'cdn.malware-host.example'))
            self.assertEqual([], h.run('INTERNET_NAME', 'other.malware-host.example'))
            h.run('IP_ADDRESS', '50.16.16.211')

            self.assertEqual(1, len([u for u in h.urls() if 'urlhaus' in u]))
            self.assertEqual(1, len(h.data('MALICIOUS_IPADDR')))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_all_lists_failing_sets_errorState(self):
        with self.harness() as h:
            h.route(FEODO, text='', code=503)
            h.route(URLHAUS, text='{"status":429}', code=429)

            self.assertEqual([], h.run('IP_ADDRESS', '50.16.16.211'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '178.62.3.223'))
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_feodo_failure_without_key_sets_errorState(self):
        with self.harness(api_key='') as h:
            h.route(FEODO, text=None, code=200)

            self.assertEqual([], h.run('IP_ADDRESS', '50.16.16.211'))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_disabled_checks_make_no_requests(self):
        with self.harness(abusefeodoip=False, abuseurlhaus=False) as h:
            self.route_lists(h)
            self.assertEqual([], h.run('IP_ADDRESS', '50.16.16.211'))
            self.assertEqual([], h.requests)

        with self.harness(checkaffiliates=False, checkcohosts=False, checknetblocks=False, checksubnets=False) as h:
            self.route_lists(h)
            for etype, data in [('AFFILIATE_IPADDR', '50.16.16.211'), ('CO_HOSTED_SITE', 'cdn.malware-host.example'),
                                ('NETBLOCK_OWNER', '50.16.16.0/24'), ('NETBLOCK_MEMBER', '50.16.16.0/24')]:
                self.assertEqual([], h.run(etype, data))
            self.assertEqual([], h.requests)
