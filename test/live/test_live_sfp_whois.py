import json
import unittest

import ipwhois
import whois

from test.live.conftest import live_fetch


class TestLiveWhois(unittest.TestCase):
    """WHOIS, RDAP bootstrap and registry RDAP still serve what sfp_whois parses."""

    def test_whois_text_and_registrar(self):
        w = whois.whois('spiderfoot.net')
        self.assertGreater(len(w.text), 250)
        self.assertTrue(w.get('registrar'))

    def test_iana_rdap_bootstrap_shape(self):
        res = live_fetch('https://data.iana.org/rdap/dns.json')
        self.assertEqual('200', res['code'])
        services = json.loads(res['content'])['services']
        dev = [urls for tlds, urls in services if 'dev' in tlds]
        self.assertTrue(dev and dev[0][0].startswith('https://'))

    def test_registry_rdap_domain_shape(self):
        res = live_fetch('https://pubapi.registry.google/rdap/domain/web.dev',
                         headers={'Accept': 'application/rdap+json, application/json'})
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('domain', data['objectClassName'])
        registrars = [e for e in data['entities'] if 'registrar' in e.get('roles', [])]
        self.assertTrue(registrars)
        self.assertIn('fn', [p[0] for p in registrars[0]['vcardArray'][1]])

    def test_ipwhois_rdap_lookup(self):
        r = ipwhois.IPWhois('8.8.8.0').lookup_rdap(depth=1)
        self.assertEqual('15169', r['asn'])
        self.assertEqual('8.8.8.0/24', r['network']['cidr'])
