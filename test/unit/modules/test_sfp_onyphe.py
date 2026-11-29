# Fixtures (test/unit/modules/fixtures/sfp_onyphe/). ONYPHE needs a key, none was available:
#   error_invalid_key.json  real HTTP 400 reply of https://www.onyphe.io/api/v2/simple/geoloc/8.8.8.8
#                           sent with "Authorization: bearer invalidkey", captured 2026-11-29 (myip redacted)
#   geoloc/threatlist/vulnscan/pastries/empty_8.8.8.8.json
#                           response envelope (count, error, max_page, myip, page, page_size, results,
#                           status, text, took, total) as documented at
#                           https://search.onyphe.io/docs/general-apis/simple (read 2026-11-29); the
#                           documented example elides result bodies, so each result carries @category,
#                           @timestamp and the per-category fields the module reads.
import unittest

from modules.sfp_onyphe import sfp_onyphe
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

API = r'^https://www\.onyphe\.io/api/v2/simple/'


class TestModuleOnyphe(unittest.TestCase):

    def test_opts(self):
        module = sfp_onyphe()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_onyphe()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_onyphe()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_onyphe()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_onyphe()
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

    def harness(self, **opts):
        return ModuleHarness(sfp_onyphe, self.default_options,
                             opts={**self.default_options, 'api_key': 'k', 'age_limit_days': 0, **opts},
                             target_value='8.8.8.8', target_type='IP_ADDRESS')

    def route_all(self, h, empty=()):
        for category in ('geoloc', 'pastries', 'threatlist', 'vulnscan'):
            name = 'empty' if category in empty else category
            h.route(API + category + r'/8\.8\.8\.8\?page=1$', json=fixture_json(f'sfp_onyphe/{name}_8.8.8.8.json'))

    def test_handleEvent_ip_emits_geo_threat_leak_and_cve_events(self):
        with self.harness() as h:
            self.route_all(h)
            h.sf.cveInfo = lambda cve: ('VULNERABILITY_CVE_CRITICAL', f'{cve}\n<SFURL>https://nvd.nist.gov/vuln/detail/{cve}</SFURL>')

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual([], h.unmatched)
            self.assertEqual(4, len(h.requests))
            for req in h.requests:
                self.assertEqual('bearer k', req['headers']['Authorization'])
            self.assertEqual(['Mountain View, United States'], h.data('GEOINFO'))
            self.assertEqual(['37.4056,-122.0775'], h.data('PHYSICAL_COORDINATES'))
            self.assertEqual(['resolvers: 8.8.8.8 8.8.4.4 1.1.1.1'], h.data('LEAKSITE_CONTENT'))
            # Two rows from the same list are one finding.
            self.assertEqual(['ONYPHE - abuse.ch Feodo Tracker [8.8.8.8]'], h.data('MALICIOUS_IPADDR'))
            self.assertEqual([
                'CVE-2021-44228\n<SFURL>https://nvd.nist.gov/vuln/detail/CVE-2021-44228</SFURL>',
                'CVE-2021-45046\n<SFURL>https://nvd.nist.gov/vuln/detail/CVE-2021-45046</SFURL>',
            ], h.data('VULNERABILITY_CVE_CRITICAL'))
            self.assertEqual(4, len(h.data('RAW_RIR_DATA')))
            self.assertEqual({'RAW_RIR_DATA', 'GEOINFO', 'PHYSICAL_COORDINATES', 'LEAKSITE_CONTENT',
                              'MALICIOUS_IPADDR', 'VULNERABILITY_CVE_CRITICAL'}, h.types())

    def test_handleEvent_skips_records_older_than_age_limit(self):
        stale = {}
        for category in ('geoloc', 'pastries', 'threatlist', 'vulnscan'):
            body = fixture_json(f'sfp_onyphe/{category}_8.8.8.8.json')
            for r in body['results']:
                r['@timestamp'] = '2019-01-01T00:00:00.000Z'
            stale[category] = body
        with self.harness(age_limit_days=30) as h:
            for category, body in stale.items():
                h.route(API + category + '/', json=body)
            h.sf.cveInfo = lambda cve: self.fail('stale CVE looked up')

            h.run('IP_ADDRESS', '8.8.8.8')

            # Only the raw responses remain.
            self.assertEqual({'RAW_RIR_DATA'}, h.types())

    def test_handleEvent_stale_row_does_not_hide_fresh_row_of_same_list(self):
        threats = fixture_json('sfp_onyphe/threatlist_8.8.8.8.json')
        # Same list twice: an old sighting first, then a current one.
        threats['results'][0]['@timestamp'] = '2019-01-01T00:00:00.000Z'
        with self.harness(age_limit_days=30) as h:
            self.route_all(h, empty=('geoloc', 'pastries', 'vulnscan'))
            h.routes = [r for r in h.routes if 'threatlist' not in r['re'].pattern]
            h.route(API + r'threatlist/', json=threats)

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual(['ONYPHE - abuse.ch Feodo Tracker [8.8.8.8]'], h.data('MALICIOUS_IPADDR'))

    def test_handleEvent_non_dict_results_are_ignored(self):
        geo = fixture_json('sfp_onyphe/geoloc_8.8.8.8.json')
        geo['results'].insert(0, 'not a record')
        with self.harness() as h:
            self.route_all(h, empty=('pastries', 'threatlist', 'vulnscan'))
            h.routes = [r for r in h.routes if 'geoloc' not in r['re'].pattern]
            h.route(API + r'geoloc/', json=geo)

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual(['Mountain View, United States'], h.data('GEOINFO'))

    def test_handleEvent_empty_results_emit_nothing(self):
        with self.harness() as h:
            self.route_all(h, empty=('geoloc', 'pastries', 'threatlist', 'vulnscan'))

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual([], h.emitted())
            self.assertEqual(4, len(h.requests))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_rejected_key_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text=fixture_text('sfp_onyphe/error_invalid_key.json'), code=400)

            h.run('IP_ADDRESS', '8.8.8.8')
            h.run('IP_ADDRESS', '8.8.4.4')

            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.emitted())

    def test_handleEvent_rate_limit_sets_errorState(self):
        with self.harness() as h:
            h.route(API, text='', code=429)

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.emitted())

    def test_handleEvent_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(API, text='<html>maintenance</html>', code=200)

            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)

    def test_query_paid_plan_follows_pages(self):
        page1 = fixture_json('sfp_onyphe/geoloc_8.8.8.8.json')
        page1['max_page'] = 2
        page2 = fixture_json('sfp_onyphe/geoloc_8.8.8.8.json')
        page2['page'] = 2
        page2['max_page'] = 2
        page2['results'][0]['city'] = 'Ashburn'
        with self.harness(paid_plan=True) as h:
            h.route(API + r'geoloc/8\.8\.8\.8\?page=1$', json=page1)
            h.route(API + r'geoloc/8\.8\.8\.8\?page=2$', json=page2)

            pages = h.module.query('geoloc', '8.8.8.8')

            self.assertEqual([1, 2], [p['page'] for p in pages])
            self.assertEqual(['Mountain View', 'Ashburn'], [p['results'][0]['city'] for p in pages])

    def test_query_free_plan_reads_one_page(self):
        page1 = fixture_json('sfp_onyphe/geoloc_8.8.8.8.json')
        page1['max_page'] = 5
        with self.harness() as h:
            h.route(API + r'geoloc/', json=page1)

            self.assertEqual(1, len(h.module.query('geoloc', '8.8.8.8')))
            self.assertEqual(1, len(h.requests))
