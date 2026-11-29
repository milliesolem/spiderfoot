# Fixtures (test/unit/modules/fixtures/sfp_whois/), captured 2026-11-29:
#   whois_spiderfoot.net.txt        python-whois 0.9.6 text of whois.whois('spiderfoot.net') (Verisign registry record)
#   rdap_web.dev.json               https://pubapi.registry.google/rdap/domain/web.dev; Google Registry runs no
#                                   WHOIS server any more (python-whois answers "Socket not responding: [Errno -2]
#                                   Name or service not known"). The abuse contact's personal name is replaced and
#                                   only the first notice kept.
#   iana_rdap_dns.json              https://data.iana.org/rdap/dns.json trimmed to the services for dev, com and net
#   ipwhois_lookup_rdap_8.8.8.0.json  ipwhois 1.1.0 IPWhois('8.8.8.0').lookup_rdap(depth=1), trimmed
import unittest
from unittest import mock

import ipwhois.exceptions
import whois

import modules.sfp_whois as sfp_whois_module
from modules.sfp_whois import sfp_whois
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

IANA = r'^https://data\.iana\.org/rdap/dns\.json$'
GOOGLE_RDAP = r'^https://pubapi\.registry\.google/rdap/domain/web\.dev$'
SOCKET_ERROR = 'Socket not responding: [Errno -2] Name or service not known'


def whois_entry(domain, text):
    return whois.parser.WhoisEntry.load(domain, text)


class TestModuleWhois(unittest.TestCase):

    def test_opts(self):
        module = sfp_whois()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_whois()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_whois()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_whois()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target_value='spiderfoot.net', **opts):
        return ModuleHarness(sfp_whois, self.default_options, opts={**self.default_options, **opts},
                             target_value=target_value, target_type='INTERNET_NAME')

    def test_handleEvent_domain_whois_emits_record_and_registrar(self):
        text = fixture_text('sfp_whois/whois_spiderfoot.net.txt')
        with self.harness() as h, mock.patch.object(sfp_whois_module.whois, 'whois',
                                                    return_value=whois_entry('spiderfoot.net', text)) as w:
            h.run('DOMAIN_NAME', 'spiderfoot.net')

            w.assert_called_once_with('spiderfoot.net')
            self.assertEqual([], h.requests)
            self.assertEqual(['DOMAIN_WHOIS', 'DOMAIN_REGISTRAR'], [e.eventType for e in h.emitted()])
            self.assertEqual([text], h.data('DOMAIN_WHOIS'))
            self.assertEqual(['GoDaddy.com, LLC'], h.data('DOMAIN_REGISTRAR'))

    def test_handleEvent_affiliate_and_similar_domains_get_their_own_types(self):
        text = fixture_text('sfp_whois/whois_spiderfoot.net.txt')
        with self.harness(target_value='example.com') as h, \
                mock.patch.object(sfp_whois_module.whois, 'whois', return_value=whois_entry('spiderfoot.net', text)):
            h.run('AFFILIATE_DOMAIN_NAME', 'spiderfoot.net')
            h.run('SIMILARDOMAIN', 'spiderfoot.com')
            h.run('CO_HOSTED_SITE_DOMAIN', 'spiderfoot.org')

            self.assertEqual(['AFFILIATE_DOMAIN_WHOIS', 'SIMILARDOMAIN_WHOIS', 'CO_HOSTED_SITE_DOMAIN_WHOIS'],
                             [e.eventType for e in h.emitted()])
            self.assertEqual([], h.data('DOMAIN_REGISTRAR'))

    def test_handleEvent_registrar_list_is_split(self):
        entry = mock.MagicMock()
        entry.text = 'x' * 300
        entry.get.return_value = ['Registrar One', 'Registrar One', 'Registrar Two']
        with self.harness() as h, mock.patch.object(sfp_whois_module.whois, 'whois', return_value=entry):
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(['Registrar One', 'Registrar Two'], h.data('DOMAIN_REGISTRAR'))

    def test_handleEvent_falls_back_to_rdap_when_whois_server_is_gone(self):
        rdap = fixture_text('sfp_whois/rdap_web.dev.json')
        with self.harness(target_value='web.dev') as h, \
                mock.patch.object(sfp_whois_module.whois, 'whois', return_value=whois_entry('web.dev', SOCKET_ERROR)):
            h.route(IANA, text=fixture_text('sfp_whois/iana_rdap_dns.json'), times=1)
            h.route(GOOGLE_RDAP, text=rdap, headers={'Content-Type': 'application/rdap+json'})

            h.run('DOMAIN_NAME', 'web.dev')

            self.assertEqual([], h.unmatched)
            self.assertEqual('application/rdap+json, application/json', h.requests[1]['headers']['Accept'])
            self.assertEqual([rdap], h.data('DOMAIN_WHOIS'))
            self.assertEqual(['MarkMonitor Inc.'], h.data('DOMAIN_REGISTRAR'))

    def test_rdap_bootstrap_is_cached_and_longest_suffix_wins(self):
        with self.harness() as h:
            h.route(IANA, text=fixture_text('sfp_whois/iana_rdap_dns.json'), times=1)
            self.assertEqual('https://pubapi.registry.google/rdap/', h.module.rdapBaseUrl('web.dev'))
            self.assertEqual('https://rdap.verisign.com/net/v1/', h.module.rdapBaseUrl('www.spiderfoot.net'))
            self.assertIsNone(h.module.rdapBaseUrl('example.invalid'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_whois_exception_and_rdap_failure_emit_nothing(self):
        with self.harness(target_value='web.dev') as h, \
                mock.patch.object(sfp_whois_module.whois, 'whois', side_effect=ConnectionResetError('reset')):
            h.route(IANA, text=fixture_text('sfp_whois/iana_rdap_dns.json'))
            h.route(GOOGLE_RDAP, text='{"errorCode": 404, "title": "Not Found"}', code=404)

            h.run('DOMAIN_NAME', 'web.dev')

            self.assertEqual([], h.emitted())
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_short_whois_without_rdap_is_ignored(self):
        with self.harness(rdap=False) as h, \
                mock.patch.object(sfp_whois_module.whois, 'whois', return_value=whois_entry('web.dev', SOCKET_ERROR)):
            h.run('DOMAIN_NAME', 'web.dev')
            self.assertEqual([], h.emitted())
            self.assertEqual([], h.requests)

    def test_handleEvent_netblock_uses_ipwhois_rdap(self):
        result = fixture_json('sfp_whois/ipwhois_lookup_rdap_8.8.8.0.json')
        with self.harness(target_value='8.8.8.8') as h, mock.patch.object(sfp_whois_module.ipwhois, 'IPWhois') as cls:
            cls.return_value.lookup_rdap.return_value = result

            h.run('NETBLOCK_OWNER', '8.8.8.0/24')
            h.run('NETBLOCK_OWNER', 'not a netblock')

            cls.assert_called_once_with('8.8.8.0')
            cls.return_value.lookup_rdap.assert_called_once_with(depth=1)
            self.assertEqual([str(result)], h.data('NETBLOCK_WHOIS'))
            self.assertEqual({'NETBLOCK_WHOIS'}, h.types())

    def test_handleEvent_netblock_lookup_failure_emits_nothing(self):
        with self.harness(target_value='8.8.8.8') as h, mock.patch.object(sfp_whois_module.ipwhois, 'IPWhois') as cls:
            cls.return_value.lookup_rdap.side_effect = ipwhois.exceptions.HTTPLookupError('boom')
            h.run('NETBLOCKV6_OWNER', '2001:4860::/32')
            cls.assert_called_once_with('2001:4860::')
            self.assertEqual([], h.emitted())

    def test_rdap_bootstrap_that_does_not_parse_is_not_cached(self):
        with self.harness() as h:
            h.route(IANA, text='<html>maintenance</html>', times=1)
            h.route(IANA, text=fixture_text('sfp_whois/iana_rdap_dns.json'))

            self.assertIsNone(h.module.rdapBaseUrl('web.dev'))
            self.assertNotIn('iana_rdap_dns', h.cache)
            self.assertEqual('https://pubapi.registry.google/rdap/', h.module.rdapBaseUrl('web.dev'))
            self.assertIn('iana_rdap_dns', h.cache)
            self.assertEqual(2, len(h.requests))

        with self.harness() as h:
            h.cache['iana_rdap_dns'] = '{"services": []}'  # a stale, empty cache entry is refreshed
            h.route(IANA, text=fixture_text('sfp_whois/iana_rdap_dns.json'))
            self.assertEqual('https://rdap.verisign.com/net/v1/', h.module.rdapBaseUrl('spiderfoot.net'))
            self.assertEqual(1, len(h.requests))
