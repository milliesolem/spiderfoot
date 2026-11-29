# Fixtures (sfp_certspotter/), captured 2026-11-29:
#   issuances_spiderfoot_net.json - two issuances from the real unauthenticated reply of
#       https://api.certspotter.com/v1/issuances?domain=spiderfoot.net&include_subdomains=true
#       &match_wildcards=true&expand=dns_names&expand=issuer&expand=cert_der&after=18004521423
#   The error bodies are the real shape of a 401 for an unknown key:
#       {"code": "bad_credentials", "message": "The provided API key (...) is not recognized. ..."}
import base64
import json
import unittest
from datetime import datetime, timezone
from unittest import mock


from modules.sfp_certspotter import sfp_certspotter
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', '// ===END ICANN DOMAINS===']

# The fixture certificates expire on 2027-01-25 and 2027-01-26.
NOW = datetime(2026, 11, 29, tzinfo=timezone.utc).timestamp()
AFTER_EXPIRY = datetime(2027, 2, 1, tzinfo=timezone.utc).timestamp()

API = r'^https://api\.certspotter\.com/v1/issuances\?'


class TestModuleiCertspotter(unittest.TestCase):

    def test_opts(self):
        module = sfp_certspotter()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_certspotter()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_certspotter()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_certspotter()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_query_unauthenticated(self):
        # SSLMate allows a limited number of unauthenticated queries, so a
        # missing key is no longer fatal (it used to set errorState).
        with ModuleHarness(sfp_certspotter, self.default_options, opts=self.default_options,
                           target_value='spiderfoot.net') as h, \
                mock.patch('modules.sfp_certspotter.time.sleep'):
            h.route(API, json=[])
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertEqual(1, len(h.requests))
            self.assertNotIn('Authorization', h.requests[0]['headers'])
            self.assertFalse(h.module.errorState)

    def harness(self, **opts):
        return ModuleHarness(sfp_certspotter, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k', **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def run_issuances(self, h, now=NOW):
        with mock.patch('modules.sfp_certspotter.time.sleep'), mock.patch('sflib.time.time', return_value=now):
            return h.run('DOMAIN_NAME', 'spiderfoot.net')

    def test_handleEvent_should_parse_issuances_and_certificates(self):
        with self.harness() as h:
            h.route(API + r'(?!.*after=)', json=fixture_json('sfp_certspotter/issuances_spiderfoot_net.json'))
            h.route(API + r'.*after=18026482017', json=[])
            h.dns_answer('A', 'www.spiderfoot.net', ['172.67.162.150'])
            self.run_issuances(h)

            self.assertEqual(['www.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual(['hx.spiderfoot.net'], h.data('INTERNET_NAME_UNRESOLVED'))
            # sflib.parseCert gives RFC 4514 names (most specific attribute first)
            self.assertEqual(["CN=YE1,O=Let's Encrypt,C=US", "CN=YR2,O=Let's Encrypt,C=US"],
                             h.data('SSL_CERTIFICATE_ISSUER'))
            self.assertEqual(['CN=hx.spiderfoot.net', 'CN=www.spiderfoot.net'],
                             h.data('SSL_CERTIFICATE_ISSUED'))
            raw = h.data('SSL_CERTIFICATE_RAW')
            self.assertEqual(2, len(raw))
            self.assertIn('DNS:*.hx.spiderfoot.net, DNS:hx.spiderfoot.net', raw[0])
            self.assertIn('DNS:www.spiderfoot.net', raw[1])
            self.assertEqual([], h.data('SSL_CERTIFICATE_EXPIRED'))
            self.assertEqual([], h.data('SSL_CERTIFICATE_EXPIRING'))
            self.assertEqual([], h.data('DOMAIN_NAME'))
            self.assertEqual([], h.data('CO_HOSTED_SITE'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

            # Second page continues after the last issuance id, and the
            # non-deprecated cert_der field is requested.
            self.assertEqual(2, len(h.requests))
            first, second = h.urls()
            for param in ['domain=spiderfoot.net', 'include_subdomains=true', 'expand=dns_names',
                          'expand=issuer', 'expand=cert_der']:
                self.assertIn(param, first)
            self.assertNotIn('after=', first)
            self.assertIn('after=18026482017', second)
            auth = 'Basic ' + base64.b64encode(b'k:').decode()
            self.assertEqual(auth, h.requests[0]['headers']['Authorization'])

    def test_handleEvent_expired_certificates_are_reported(self):
        with self.harness(verify=False) as h:
            h.route(API + r'(?!.*after=)', json=fixture_json('sfp_certspotter/issuances_spiderfoot_net.json'))
            h.route(API, json=[])
            self.run_issuances(h, now=AFTER_EXPIRY)
            self.assertEqual(['2027-01-25 23:20:06', '2027-01-26 03:23:38'], h.data('SSL_CERTIFICATE_EXPIRED'))
            self.assertEqual([], h.data('SSL_CERTIFICATE_EXPIRING'))
            self.assertEqual(['hx.spiderfoot.net', 'www.spiderfoot.net'], sorted(h.data('INTERNET_NAME')))

    def test_handleEvent_deprecated_cert_object_still_parsed(self):
        issuance = fixture_json('sfp_certspotter/issuances_spiderfoot_net.json')[1]
        issuance['cert'] = {'type': 'cert', 'data': issuance.pop('cert_der')}
        with self.harness(verify=False) as h:
            h.route(API + r'(?!.*after=)', json=[issuance])
            h.route(API, json=[])
            self.run_issuances(h)
            self.assertEqual(['CN=www.spiderfoot.net'], h.data('SSL_CERTIFICATE_ISSUED'))

    def test_handleEvent_names_outside_target_are_cohosts(self):
        issuance = {'id': '1', 'dns_names': ['spiderfoot.org', '*.spiderfoot.net', 'spiderfoot.net']}
        with self.harness(verify=False) as h:
            h.route(API + r'(?!.*after=)', json=[issuance])
            h.route(API, json=[])
            self.run_issuances(h)
            self.assertEqual(['spiderfoot.org'], h.data('CO_HOSTED_SITE'))
            self.assertEqual(['spiderfoot.org'], h.data('CO_HOSTED_SITE_DOMAIN'))
            # The wildcard collapses onto the queried domain, which is not re-reported.
            self.assertEqual([], h.data('INTERNET_NAME'))
            self.assertEqual([], h.data('SSL_CERTIFICATE_RAW'))

    def test_handleEvent_hosts_are_reported_once_across_events(self):
        issuance = {'id': '1', 'dns_names': ['www.spiderfoot.net']}
        with self.harness(verify=False) as h, mock.patch('modules.sfp_certspotter.time.sleep'):
            h.route(API + r'(?!.*after=)', json=[issuance])
            h.route(API, json=[])
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            h.run('DOMAIN_NAME', 'spiderfoot.org')
            # Two pages per domain: the issuance, then the empty page after it.
            self.assertEqual(4, len(h.requests))
            self.assertEqual(['www.spiderfoot.net'], h.data('INTERNET_NAME'))

    def test_handleEvent_max_pages_limits_pagination(self):
        with self.harness(verify=False, max_pages=1) as h:
            h.route(API, json=fixture_json('sfp_certspotter/issuances_spiderfoot_net.json'))
            self.run_issuances(h)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_bad_credentials_should_set_errorState(self):
        body = {'code': 'bad_credentials', 'message': 'The provided API key (k_********) is not recognized.'}
        with self.harness() as h:
            h.route(API, code=401, text=json.dumps(body))
            self.assertEqual([], self.run_issuances(h))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.org'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_rate_limited_should_set_errorState(self):
        body = {'code': 'rate_limited', 'message': 'Client request rate has exceeded what your subscription allows'}
        with self.harness() as h:
            h.route(API, code=429, text=json.dumps(body))
            self.assertEqual([], self.run_issuances(h))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_malformed_json_should_emit_nothing(self):
        with self.harness() as h:
            h.route(API, text='<html>maintenance</html>')
            self.assertEqual([], self.run_issuances(h))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_issuances_are_skipped(self):
        data = ['junk', {'id': '7', 'dns_names': [None, 'mail.spiderfoot.net']}, 42]
        with self.harness(verify=False) as h:
            h.route(API + r'(?!.*after=)', json=data)
            h.route(API, json=[])
            self.run_issuances(h)
            self.assertEqual(['mail.spiderfoot.net'], h.data('INTERNET_NAME'))
            # The last element carries no id, so there is no next page to ask for.
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_empty_result_should_emit_nothing(self):
        with self.harness() as h:
            h.route(API, json=[])
            self.assertEqual([], self.run_issuances(h))
            self.assertFalse(h.module.errorState)
