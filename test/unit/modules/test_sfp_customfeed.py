# Fixtures (test/unit/modules/fixtures/sfp_customfeed/):
#   drop.txt        real GET https://www.spamhaus.org/drop/drop.txt, 2026-11-29, trimmed to its four header
#                   comment lines and first eight netblocks ("CIDR ; SBL id")
#   mixed_feed.txt  assembled from entries captured on 2026-11-29 by the threat-feeds-2 batch (OpenPhish hosts,
#                   VX Vault IPs, a Tor exit IPv6, a PhishStats hosting range and its ASN), with CRLF line endings,
#                   '#' and ';' comments, a full-notation IPv6 address and both ASN spellings
#   stevenblack_hosts.txt  real GET https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts (hosts-file
#                   format), 2026-11-29, first 48 lines: comment header, localhost/broadcast/IPv6 loopback records,
#                   "0.0.0.0 0.0.0.0" and the first blocked names
#   openphish_urls.txt  first six lines of the OpenPhish community feed (a URL list), 2026-11-29, plus two
#                   hand-written URLs with an IPv6 literal and with credentials, port and fragment
import unittest

from modules.sfp_customfeed import sfp_customfeed
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_path, fixture_text

FEED_URL = 'https://feeds.example.org/threats.txt'
TLDS = ['com', 'it', 'io', 'github.io', 'app', 'vercel.app', 'net', 'org']


def mixed_feed():
    # read bytes: fixture_text() would fold the CRLF line endings
    return fixture_path('sfp_customfeed/mixed_feed.txt').read_bytes().decode('utf-8')


def text(data):
    return f'Custom Threat Data [{data}]\n<SFURL>{FEED_URL}</SFURL>'


class TestModuleCustomfeed(unittest.TestCase):

    def test_opts(self):
        module = sfp_customfeed()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_customfeed()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_customfeed()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_customfeed()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_feed_url_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_customfeed()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'IP_ADDRESS'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def harness(self, feed=None, code=200, **opts):
        h = ModuleHarness(sfp_customfeed, self.default_options,
                          opts={**self.default_options, '_internettlds': TLDS, 'url': FEED_URL, **opts},
                          target_value='spiderfoot.net', target_type='INTERNET_NAME')
        h.route(r'^https://feeds\.example\.org/threats\.txt$', text=mixed_feed() if feed is None else feed, code=code)
        return h

    def test_parseFeed(self):
        with self.harness() as h:
            feed = h.module.parseFeed(mixed_feed())

            self.assertEqual({'asteriod-v7.github.io', 'ads-6mgu.vercel.app', 'kokorostore.it'}, feed['hosts'])
            self.assertEqual({'2.27.61.69', '85.215.159.4', '2620:7:6003::141'}, feed['ips'])
            self.assertEqual(['95.85.244.0/24'], [str(net) for net in feed['networks']])
            self.assertEqual({'208885', '57509'}, feed['asns'])

    def test_handleEvent_listed_ip_and_host(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '85.215.159.4')
            self.assertEqual([('MALICIOUS_IPADDR', text('85.215.159.4'))], [(e.eventType, e.data) for e in events])
            self.assertEqual('85.215.159.4', events[0].sourceEvent.data)

            events = h.run('INTERNET_NAME', 'Asteriod-V7.GitHub.io')
            self.assertEqual([('MALICIOUS_INTERNET_NAME', text('Asteriod-V7.GitHub.io'))],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_listed_domain_covers_subdomains_only(self):
        with self.harness() as h:
            h.run('INTERNET_NAME', 'media.shop.kokorostore.it')
            h.run('AFFILIATE_INTERNET_NAME', 'kokorostore.it')
            h.run('CO_HOSTED_SITE', 'ads-6mgu.vercel.app')

            self.assertEqual([text('media.shop.kokorostore.it')], h.data('MALICIOUS_INTERNET_NAME'))
            self.assertEqual([text('kokorostore.it')], h.data('MALICIOUS_AFFILIATE_INTERNET_NAME'))
            self.assertEqual([text('ads-6mgu.vercel.app')], h.data('MALICIOUS_COHOST'))

            # neither parents of a listed host nor look-alikes match
            for host in ['github.io', 'vercel.app', 'kokorostore.it.evil.com', 'notkokorostore.it', 'kokorostoreXit']:
                self.assertEqual([], h.run('INTERNET_NAME', host))

    def test_handleEvent_ip_inside_listed_netblock_and_ipv6(self):
        with self.harness() as h:
            h.run('AFFILIATE_IPADDR', '95.85.244.113')
            h.run('IPV6_ADDRESS', '2620:7:6003::141')
            h.run('AFFILIATE_IPV6_ADDRESS', '2620:0007:6003::0141')

            self.assertEqual([text('95.85.244.113'), text('2620:0007:6003::0141')], h.data('MALICIOUS_AFFILIATE_IPADDR'))
            self.assertEqual([text('2620:7:6003::141')], h.data('MALICIOUS_IPADDR'))

    def test_handleEvent_netblocks_and_asns(self):
        with self.harness() as h:
            h.run('NETBLOCK_OWNER', '2.27.61.0/24')
            h.run('NETBLOCK_MEMBER', '95.85.0.0/16')
            h.run('NETBLOCKV6_OWNER', '2620:7:6003::/48')
            h.run('BGP_AS_OWNER', '208885')
            h.run('BGP_AS_MEMBER', '57509')

            self.assertEqual([text('2.27.61.0/24'), text('2620:7:6003::/48')], h.data('MALICIOUS_NETBLOCK'))
            self.assertEqual([text('95.85.0.0/16')], h.data('MALICIOUS_SUBNET'))
            self.assertEqual([text('208885'), text('57509')], h.data('MALICIOUS_ASN'))

    def test_handleEvent_spamhaus_drop_format(self):
        with self.harness(feed=fixture_text('sfp_customfeed/drop.txt')) as h:
            h.run('IP_ADDRESS', '1.19.200.1')
            h.run('NETBLOCK_OWNER', '2.27.62.128/25')

            self.assertEqual([text('1.19.200.1')], h.data('MALICIOUS_IPADDR'))
            self.assertEqual([text('2.27.62.128/25')], h.data('MALICIOUS_NETBLOCK'))
            self.assertEqual([], h.run('IP_ADDRESS', '1.20.0.1'))
            self.assertEqual(set(), h.module.feed['hosts'])

    def test_handleEvent_unlisted_emits_nothing(self):
        with self.harness() as h:
            for etype, data in [('IP_ADDRESS', '8.8.8.8'), ('IP_ADDRESS', '2.27.61.6'), ('INTERNET_NAME', 'spiderfoot.net'),
                                ('NETBLOCK_OWNER', '8.8.8.0/24'), ('NETBLOCKV6_MEMBER', '2001:db8::/32'),
                                ('BGP_AS_OWNER', '15169'), ('IPV6_ADDRESS', '2620:7:6003::142')]:
                self.assertEqual([], h.run(etype, data))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_fetch_failure_sets_errorState(self):
        for code, body in [(404, '<html>Not Found</html>'), (200, None), (200, '')]:
            with self.subTest(code=code, body=body), ModuleHarness(
                    sfp_customfeed, self.default_options,
                    opts={**self.default_options, '_internettlds': TLDS, 'url': FEED_URL}) as h:
                h.route(r'feeds\.example\.org', text=body, code=code)

                self.assertEqual([], h.run('IP_ADDRESS', '85.215.159.4'))
                self.assertTrue(h.module.errorState)
                self.assertEqual([], h.run('IP_ADDRESS', '2.27.61.69'))
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_invalid_url_sets_errorState(self):
        with self.harness(url='ftp://feeds.example.org/threats.txt') as h:
            h.sf.fetchUrl = lambda url, **kwargs: None  # what SpiderFoot.fetchUrl returns for a non-HTTP URL
            self.assertEqual([], h.run('IP_ADDRESS', '85.215.159.4'))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_cacheperiod_zero_always_downloads(self):
        with self.harness() as h:
            h.cache['sfmal__customfeed_' + FEED_URL] = '8.8.8.8\n'
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.8.8'))
            self.assertEqual(1, len(h.run('IP_ADDRESS', '85.215.159.4')))
            self.assertEqual(1, len(h.requests))
            self.assertEqual('8.8.8.8\n', h.cache['sfmal__customfeed_' + FEED_URL])

    def test_handleEvent_cacheperiod_uses_cache_per_url(self):
        with self.harness(cacheperiod=24) as h:
            h.cache['sfmal__customfeed_' + FEED_URL] = '8.8.8.8\n'
            h.cache['sfmal__customfeed_https://other.example.org/list.txt'] = '85.215.159.4\n'

            self.assertEqual(1, len(h.run('IP_ADDRESS', '8.8.8.8')))
            self.assertEqual([], h.run('IP_ADDRESS', '85.215.159.4'))
            self.assertEqual([], h.requests)

        with self.harness(cacheperiod=24) as h:
            h.run('IP_ADDRESS', '85.215.159.4')
            self.assertEqual(mixed_feed(), h.cache['sfmal__customfeed_' + FEED_URL])

    def test_handleEvent_disabled_checks_make_no_requests(self):
        with self.harness(checkaffiliates=False, checkcohosts=False, checknetblocks=False, checksubnets=False) as h:
            for etype, data in [('AFFILIATE_IPADDR', '2.27.61.69'), ('AFFILIATE_INTERNET_NAME', 'kokorostore.it'),
                                ('CO_HOSTED_SITE', 'ads-6mgu.vercel.app'), ('NETBLOCK_OWNER', '2.27.61.0/24'),
                                ('NETBLOCK_MEMBER', '95.85.0.0/16'), ('NETBLOCKV6_OWNER', '2620:7:6003::/48')]:
                self.assertEqual([], h.run(etype, data))
            self.assertEqual([], h.requests)

    def test_parseFeed_hosts_file(self):
        with self.harness() as h:
            feed = h.module.parseFeed(fixture_text('sfp_customfeed/stevenblack_hosts.txt'))

            # the nine blocked names, plus the header's "127.0.0.1 localhost.localdomain" (harmless: never a scan host)
            self.assertEqual({'ad-assets.futurecdn.net', 'ck.getcookiestxt.com', 'eu1.clevertap-prod.com',
                              'wizhumpgyros.com', 'coccyxwickimp.com', 'webmail-who-int.000webhostapp.com', '010sec.com',
                              '01mspmd5yalky8.com', '0byv9mgbn0.com', 'localhost.localdomain'}, feed['hosts'])
            # the sinkhole and loopback addresses and single-label names are not entries
            self.assertEqual(set(), feed['ips'])
            self.assertFalse({'localhost', 'broadcasthost', 'ip6-localnet', '0.0.0.0'} & feed['hosts'])
            self.assertEqual(set(), feed['asns'])
            self.assertEqual([], feed['networks'])

    def test_handleEvent_hosts_file_feed(self):
        with self.harness(feed=fixture_text('sfp_customfeed/stevenblack_hosts.txt')) as h:
            h.run('INTERNET_NAME', 'wizhumpgyros.com')
            h.run('IP_ADDRESS', '127.0.0.1')

            self.assertEqual([text('wizhumpgyros.com')], h.data('MALICIOUS_INTERNET_NAME'))
            self.assertEqual([], h.data('MALICIOUS_IPADDR'))

    def test_parseFeed_url_list(self):
        with self.harness() as h:
            feed = h.module.parseFeed(fixture_text('sfp_customfeed/openphish_urls.txt'))

            self.assertEqual({'freeloginxfinity.weebly.com', 'soravitgranville.com', 'learn-ttrzzor--sso.gitbook.io',
                              'asteriod-v7.github.io', 'reverification-registry-3be9.s2467-05b.workers.dev',
                              'reverification-traceability-7be4.s2467-05b.workers.dev', 'login.example-bank.com'},
                             feed['hosts'])
            self.assertEqual({'2001:db8::10'}, feed['ips'])
            self.assertEqual([], feed['networks'])

    def test_parseFeed_comma_separated_and_inline_values(self):
        with self.harness() as h:
            feed = h.module.parseFeed('\n'.join([
                'ip,first_seen,malware',
                '198.51.100.7,2026-11-28,AsyncRAT',
                '203.0.113.9 botnet c2',
                'bad.example.net,phishing',
            ]))

            self.assertEqual({'198.51.100.7', '203.0.113.9'}, feed['ips'])
            self.assertEqual({'ip', 'bad.example.net'}, feed['hosts'])

    def test_handleEvent_feed_url_credentials_are_not_stored_in_events(self):
        url = 'https://feeds.example.org/threats.txt?api_key=s3cr3t&format=txt'
        with ModuleHarness(sfp_customfeed, self.default_options,
                           opts={**self.default_options, '_internettlds': TLDS, 'url': url}) as h:
            h.route(r'^https://feeds\.example\.org/threats\.txt\?', text=mixed_feed())
            events = h.run('IP_ADDRESS', '85.215.159.4')

            self.assertEqual(url, h.requests[0]['url'])
            self.assertEqual(['Custom Threat Data [85.215.159.4]\n'
                              '<SFURL>https://feeds.example.org/threats.txt?api_key=XXX&format=txt</SFURL>'],
                             [e.data for e in events])

    def test_parseFeed_urls_on_multi_tenant_hosts_are_ignored(self):
        # A phishing form on docs.google.com or a file on github.com is one tenant's content; the
        # tenant's own subdomain (*.github.io) counts, and so does the host listed on its own.
        with self.harness() as h:
            feed = h.module.parseFeed('\n'.join([
                'https://docs.google.com/forms/d/e/1FAIpQLSf/viewform',
                'https://github.com/someone/tool/releases/download/v1/payload.exe',
                'http://www.dropbox.com/s/abc/file.zip',
                'https://asteriod-v7.github.io/Spotify-Clone/',
                'bit.ly',
            ]))
            self.assertEqual({'asteriod-v7.github.io', 'bit.ly'}, feed['hosts'])
            self.assertEqual({'docs.google.com', 'github.com', 'www.dropbox.com'}, feed['ignored'])

    def test_handleEvent_url_on_multi_tenant_host_flags_nothing(self):
        feed = 'https://docs.google.com/forms/d/e/1FAIpQLSf/viewform\nhttps://github.com/someone/x.exe\n'
        with self.harness(feed=feed) as h:
            # github.com would otherwise also cover every *.github.com name
            for host in ['docs.google.com', 'github.com', 'gist.github.com', 'api.github.com']:
                self.assertEqual([], h.run('INTERNET_NAME', host), host)
            self.assertFalse(h.module.errorState)
