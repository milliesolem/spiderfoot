# Fixtures (sfp_c99/), taken 2026-11-29:
#   *_docs_example.json - the response examples of the OpenAPI spec served at
#       https://api.c99.nl/documentation?spec=json (subdomainfinder, ip2domains, geoip,
#       phonelookup, firewalldetector).
#   error_bad_key.json - real HTTP 200 reply of any endpoint with an unknown key.
#   error_endpoint_not_found.json - real HTTP 404 reply of the retired domainhistory,
#       ip2skype and skyperesolver endpoints.
import unittest


from modules.sfp_c99 import sfp_c99
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', 'one', 'pizza', 'kids', 'xyz',
        '// ===END ICANN DOMAINS===']

API = r'^https://api\.c99\.nl/'


class TestModuleC99(unittest.TestCase):

    def test_opts(self):
        module = sfp_c99()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_c99()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_c99()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_c99()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_c99()
        module.setup(sf, dict())

        target_value = "example target value"
        target_type = "IP_ADDRESS"
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = "ROOT"
        event_data = "example data"
        event_module = ""
        source_event = ""
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def harness(self, target='example.com', **opts):
        return ModuleHarness(sfp_c99, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k', **opts},
                             target_value=target, target_type='INTERNET_NAME')

    def test_handleEvent_domain_should_emit_subdomains_and_waf(self):
        with self.harness() as h:
            h.route(API + r'subdomainfinder\?domain=example\.com&json$',
                    json=fixture_json('sfp_c99/subdomainfinder_docs_example.json'))
            h.route(API + r'firewalldetector\?url=example\.com&json$',
                    json=fixture_json('sfp_c99/firewalldetector_docs_example.json'))
            h.dns_answer('A', 'www.example.com', ['23.77.197.7'])
            h.run('DOMAIN_NAME', 'example.com')

            self.assertEqual(['www.example.com'], h.data('INTERNET_NAME'))
            self.assertEqual(['autodiscover.example.com', 'mail.example.com'], h.data('INTERNET_NAME_UNRESOLVED'))
            self.assertEqual(['Firewall detected: Sucuri CloudProxy (Sucuri Inc.)'], h.data('WEBSERVER_TECHNOLOGY'))
            self.assertEqual(2, len(h.data('RAW_RIR_DATA')))
            self.assertEqual([], h.data('DOMAIN_NAME'))

            # The retired domainhistory endpoint is not called, and the key travels in a header.
            self.assertEqual(2, len(h.requests))
            for req in h.requests:
                self.assertEqual('k', req['headers']['X-Api-Key'])
                self.assertNotIn('key=', req['url'])

    def test_handleEvent_ip_should_emit_cohosts_and_geoip(self):
        with self.harness() as h:
            h.route(API + r'ip2domains\?ip=1\.1\.1\.1&json$', json=fixture_json('sfp_c99/ip2domains_docs_example.json'))
            h.route(API + r'proxydetector\?ip=1\.1\.1\.1&json$', json={'success': True, 'proxy': False})
            h.route(API + r'geoip\?host=1\.1\.1\.1&json$', json=fixture_json('sfp_c99/geoip_docs_example.json'))
            h.dns_answer('A', '0.pizza', ['1.1.1.1'])
            h.dns_answer('A', '000.kids', ['192.0.2.1'])
            h.dns_answer('A', 'one.one.one.one', ['1.0.0.1', '1.1.1.1'])
            h.run('IP_ADDRESS', '1.1.1.1')

            self.assertEqual(['0.pizza', 'one.one.one.one'], h.data('CO_HOSTED_SITE'))
            self.assertEqual(['Cloudflare, Inc'], h.data('PROVIDER_HOSTING'))
            # country_name "Unknown" carries no location.
            self.assertEqual([], h.data('GEOINFO'))
            self.assertEqual([], h.data('WEBSERVER_TECHNOLOGY'))
            self.assertEqual(2, len(h.data('RAW_RIR_DATA')))
            self.assertEqual(3, len(h.requests))

    def test_handleEvent_geoip_location_and_proxy(self):
        geo = {'success': True, 'ip': '192.0.2.1', 'hostname': '',
               'records': {'country_name': 'Netherlands', 'region': {'name': 'North Holland'}, 'city': 'Amsterdam',
                           'latitude': 52.37, 'longitude': 4.89, 'isp': 'Example BV'}}
        with self.harness(verify=False) as h:
            h.route(API + r'ip2domains', json={'success': True, 'count': 0, 'data': []})
            h.route(API + r'proxydetector', json={'success': True, 'proxy': True})
            h.route(API + r'geoip', json=geo)
            h.run('IP_ADDRESS', '192.0.2.1')
            self.assertEqual(['Amsterdam, North Holland, Netherlands'], h.data('GEOINFO'))
            self.assertEqual(['52.37, 4.89'], h.data('PHYSICAL_COORDINATES'))
            self.assertEqual(['Server is proxy: True'], h.data('WEBSERVER_TECHNOLOGY'))

    def test_handleEvent_cohost_cap_skips_dns_lookups(self):
        with self.harness(maxcohost=1) as h:
            h.route(API + r'ip2domains', json=fixture_json('sfp_c99/ip2domains_docs_example.json'))
            h.route(API + r'proxydetector', json={'success': True, 'proxy': False})
            h.route(API + r'geoip', json=fixture_json('sfp_c99/geoip_docs_example.json'))
            for host in ['0.pizza', '000.kids', '000071.xyz', 'one.one.one.one']:
                h.dns_answer('A', host, ['1.1.1.1'])
            resolved = []
            resolve = h.sf.resolveHost
            h.sf.resolveHost = lambda host: resolved.append(host) or resolve(host)
            h.run('IP_ADDRESS', '1.1.1.1')

            self.assertEqual(['0.pizza'], h.data('CO_HOSTED_SITE'))
            self.assertEqual({'0.pizza'}, set(resolved))

    def test_handleEvent_no_firewall_result_is_not_reported(self):
        for result in ['No firewall detected', 'None', 'Not detected']:
            with self.subTest(result=result), self.harness(verify=False) as h:
                h.route(API + r'subdomainfinder', json={'success': True, 'subdomains': []})
                h.route(API + r'firewalldetector', json={'success': True, 'result': result})
                h.run('DOMAIN_NAME', 'example.com')
                self.assertEqual([], h.data('WEBSERVER_TECHNOLOGY'))

    def test_handleEvent_phone_should_emit_carrier_and_country(self):
        with self.harness() as h:
            h.route(API + r'phonelookup\?number=%2B31637333793&json$',
                    json=fixture_json('sfp_c99/phonelookup_docs_example.json'))
            h.run('PHONE_NUMBER', '+31637333793')
            self.assertEqual(['Teleena Holding B.V.'], h.data('PROVIDER_TELCO'))
            self.assertEqual(['Netherlands'], h.data('GEOINFO'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))
            self.assertEqual([], h.unmatched)

    def test_handleEvent_unknown_key_should_set_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_c99/error_bad_key.json'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_unavailable_endpoint_is_not_fatal(self):
        with self.harness(verify=False) as h:
            h.route(API + r'subdomainfinder', code=404, text=fixture_text('sfp_c99/error_endpoint_not_found.json'))
            h.route(API + r'firewalldetector', json=fixture_json('sfp_c99/firewalldetector_docs_example.json'))
            h.run('DOMAIN_NAME', 'example.com')
            self.assertFalse(h.module.errorState)
            self.assertEqual(['Firewall detected: Sucuri CloudProxy (Sucuri Inc.)'], h.data('WEBSERVER_TECHNOLOGY'))

    def test_handleEvent_rate_limited_should_set_errorState(self):
        with self.harness() as h:
            h.route(API, code=429, text='')
            self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_malformed_json_should_emit_nothing(self):
        with self.harness() as h:
            h.route(API, text='<html>Bad Gateway</html>')
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_without_api_key_should_not_query(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
