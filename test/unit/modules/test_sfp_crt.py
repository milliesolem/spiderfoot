# Fixtures (sfp_crt/), captured 2026-11-29:
#   query_spiderfoot_net.json - five entries of the real reply of
#       https://crt.sh/?q=%25.spiderfoot.net&output=json (565 entries in total). Entries
#       29146216297 and 29284006794 are the precertificate and certificate of one issuance
#       (same serial_number).
#   cert_29146216297.pem - the real reply of https://crt.sh/?d=29146216297
import json
import unittest
from unittest import mock


from modules.sfp_crt import sfp_crt
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', '// ===END ICANN DOMAINS===']

QUERY = r'^https://crt\.sh/\?q=%25\.spiderfoot\.net&output=json$'
CERT = r'^https://crt\.sh/\?d='


class TestModuleCrt(unittest.TestCase):

    def test_opts(self):
        module = sfp_crt()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_crt()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_crt()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_crt()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parseApiResponse_nonfatal_http_response_code_should_not_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["200", "404"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_crt()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertFalse(module.errorState)

    def test_parseApiResponse_fatal_http_response_error_code_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        http_codes = ["401", "403", "429", "500", "502", "503"]
        for code in http_codes:
            with self.subTest(code=code):
                module = sfp_crt()
                module.setup(sf, dict())
                result = module.parseApiResponse({"code": code, "content": None})
                self.assertIsNone(result)
                self.assertTrue(module.errorState)

    def harness(self, **opts):
        return ModuleHarness(sfp_crt, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def run_domain(self, h, data='spiderfoot.net', event_type='DOMAIN_NAME'):
        with mock.patch('modules.sfp_crt.time.sleep'):
            return h.run(event_type, data)

    def test_handleEvent_should_report_hosts_and_fetch_each_issuance_once(self):
        with self.harness() as h:
            h.route(QUERY, json=fixture_json('sfp_crt/query_spiderfoot_net.json'))
            h.route(CERT + r'29146216297$', text=fixture_text('sfp_crt/cert_29146216297.pem'))
            h.route(CERT, code=404, text='Certificate not found')
            h.dns_answer('A', 'www.spiderfoot.net', ['172.67.162.150'])
            h.dns_answer('AAAA', 'hx.spiderfoot.net', ['2606:4700:3036::6815:1f5c'])
            self.run_domain(h)

            self.assertEqual(['hx.spiderfoot.net', 'www.spiderfoot.net'], sorted(h.data('INTERNET_NAME')))
            self.assertEqual(['forum.spiderfoot.net'], h.data('INTERNET_NAME_UNRESOLVED'))
            self.assertEqual([], h.data('DOMAIN_NAME'))
            self.assertEqual([], h.data('CO_HOSTED_SITE'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))
            raw = h.data('SSL_CERTIFICATE_RAW')
            self.assertEqual(1, len(raw))
            self.assertIn('Subject: CN=spiderfoot.net', raw[0])

            # 29284006794 shares its serial number with 29146216297: not fetched again.
            fetched = sorted(u.split('d=')[1] for u in h.urls() if '?d=' in u)
            self.assertEqual(['29103201754', '29146216297', '29563747096', '5439459031'], fetched)

    def test_handleEvent_fetchcerts_disabled_only_queries_once(self):
        with self.harness(fetchcerts=False, verify=False) as h:
            h.route(QUERY, json=fixture_json('sfp_crt/query_spiderfoot_net.json'))
            self.run_domain(h)
            self.assertEqual(1, len(h.requests))
            self.assertEqual(['forum.spiderfoot.net', 'hx.spiderfoot.net', 'www.spiderfoot.net'],
                             sorted(h.data('INTERNET_NAME')))
            self.assertEqual([], h.data('SSL_CERTIFICATE_RAW'))

    def test_handleEvent_names_outside_target_are_cohosts(self):
        entry = {'id': 1, 'serial_number': 'aa', 'name_value': 'spiderfoot.org\n*.spiderfoot.net\nadmin@spiderfoot.net'}
        with self.harness(fetchcerts=False, verify=False) as h:
            h.route(QUERY, json=[entry])
            self.run_domain(h)
            self.assertEqual(['spiderfoot.org'], h.data('CO_HOSTED_SITE'))
            self.assertEqual(['spiderfoot.org'], h.data('CO_HOSTED_SITE_DOMAIN'))
            # The wildcard collapses onto the queried domain; e-mail SANs are not host names.
            self.assertEqual([], h.data('INTERNET_NAME'))

    def test_handleEvent_transient_gateway_error_is_retried(self):
        with self.harness(fetchcerts=False, verify=False) as h:
            h.route(QUERY, code=502, text='<html><head><title>502 Bad Gateway</title></head></html>', times=1)
            h.route(QUERY, json=fixture_json('sfp_crt/query_spiderfoot_net.json'))
            self.run_domain(h)
            self.assertEqual(2, len(h.requests))
            self.assertFalse(h.module.errorState)
            self.assertEqual(3, len(h.data('INTERNET_NAME')))

    def test_handleEvent_persistent_gateway_error_should_set_errorState(self):
        with self.harness() as h:
            h.route(QUERY, code=502, text='<html><head><title>502 Bad Gateway</title></head></html>')
            self.assertEqual([], self.run_domain(h))
            self.assertEqual(1 + h.module.retries, len(h.requests))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_no_certificates_should_emit_nothing(self):
        with self.harness() as h:
            h.route(QUERY, json=[])
            self.assertEqual([], self.run_domain(h))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_should_emit_nothing(self):
        with self.harness() as h:
            h.route(QUERY, text='<html>Sorry, something went wrong</html>')
            self.assertEqual([], self.run_domain(h))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rate_limited_certificate_download_should_set_errorState(self):
        with self.harness(verify=False) as h:
            h.route(QUERY, json=fixture_json('sfp_crt/query_spiderfoot_net.json'))
            h.route(CERT, code=429, text='Too Many Requests')
            self.run_domain(h)
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len([u for u in h.urls() if '?d=' in u]))
            # Names already listed in the search result are still reported.
            self.assertEqual(3, len(h.data('INTERNET_NAME')))

    def test_handleEvent_rate_limited_download_without_body_should_set_errorState(self):
        with self.harness(verify=False) as h:
            h.route(QUERY, json=fixture_json('sfp_crt/query_spiderfoot_net.json'))
            h.route(CERT, code=429, text=None)
            self.run_domain(h)
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len([u for u in h.urls() if '?d=' in u]))

    def test_handleEvent_search_waits_longer_than_the_crt_sh_gateway(self):
        # crt.sh's gateway answers 502 after 60 s; the client must outlast it to see (and retry) that 502.
        with self.harness(fetchcerts=False) as h:
            h.route(QUERY, json=[])
            self.run_domain(h)
            self.assertGreater(h.requests[0]['timeout'], 60)

    def test_handleEvent_internet_name_is_queried_with_wildcard(self):
        with self.harness(fetchcerts=False) as h:
            h.route(r'^https://crt\.sh/\?q=%25\.www\.spiderfoot\.net&output=json$', text=json.dumps([]))
            self.run_domain(h, data='www.spiderfoot.net', event_type='INTERNET_NAME')
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.unmatched)
