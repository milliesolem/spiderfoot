# Fixtures (test/unit/modules/fixtures/sfp_builtwith/), read 2026-11-29:
#   domain_hotelscombined.com.json       the official Domain API sample https://api.builtwith.com/samples/domain_api_v22.json
#                                        (the abridged v26 shape in https://api.builtwith.com/llms.txt is the same),
#                                        trimmed to three paths and four technologies; personal names and e-mails
#                                        replaced by role addresses, one generic and one affiliate e-mail added
#   relationships_example.com.json       the official Relationships API sample
#                                        https://api.builtwith.com/samples/relationship_api_v5.json, verbatim (with BOM)
#   relationships_example.com_page1.json hand-built first page in the same shape (more_results/next_page set),
#                                        with an ip identifier and one identifier last seen in 2012
#   api_key_incorrect.json               real HTTP 200 body of https://api.builtwith.com/v26/api.json?KEY=invalid&...,
#                                        captured 2026-11-29
#   out_of_credits.json, invalid_domain.json
#                                        hand-built with codes -3 and -8 of https://api.builtwith.com/errorCodes
import unittest

from modules.sfp_builtwith import sfp_builtwith
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from unittest import mock
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

DOMAIN_API = r'^https://api\.builtwith\.com/v26/api\.json\?KEY=k&LOOKUP='
REL_API = r'^https://api\.builtwith\.com/rv5/api\.json\?KEY=k&LOOKUP='
TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', '// ===END ICANN DOMAINS===']
NOW = 1795910400  # 2026-11-29T00:00:00Z


class TestModulebuiltwith(unittest.TestCase):

    def test_opts(self):
        module = sfp_builtwith()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_builtwith()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_builtwith()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_builtwith()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_builtwith()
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

    def harness(self, target_value='hotelscombined.com', **opts):
        return ModuleHarness(sfp_builtwith, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'api_key': 'k', 'maxage': 3650, **opts},
                             target_value=target_value, target_type='INTERNET_NAME')

    def run_at_now(self, h, event_type, data):
        with mock.patch('modules.sfp_builtwith.time.time', return_value=NOW):
            return h.run(event_type, data)

    def test_handleEvent_no_api_key_makes_no_request(self):
        with ModuleHarness(sfp_builtwith, self.default_options, opts=self.default_options) as h:
            h.run('DOMAIN_NAME', 'hotelscombined.com')
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_handleEvent_domain_api_emits_contacts_hosts_and_recent_technologies(self):
        with self.harness() as h:
            h.route(DOMAIN_API + r'hotelscombined\.com$', json=fixture_json('sfp_builtwith/domain_hotelscombined.com.json'))
            h.route(REL_API + r'hotelscombined\.com&IP=yes&PAGE=1$', json={'Relationships': [], 'Errors': []})

            self.run_at_now(h, 'DOMAIN_NAME', 'hotelscombined.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['Possible full name: Example Contact'], h.data('RAW_RIR_DATA'))
            self.assertEqual(['domains@hotelscombined.com', 'hotelier@hotelscombined.com', 'rateguarantee@hotelscombined.com'],
                             h.data('EMAILADDR'))
            self.assertEqual(['sales@hotelscombined.com'], h.data('EMAILADDR_GENERIC'))
            self.assertEqual(['partners@example.org'], h.data('AFFILIATE_EMAILADDR'))
            self.assertEqual(['+61280146611', '+61899040353'], h.data('PHONE_NUMBER'))
            self.assertEqual(['blog.hotelscombined.com'], h.data('INTERNET_NAME'))
            self.assertEqual([], h.data('DOMAIN_NAME'))
            # nginx 0.8 and WordPress 3.6 were last seen in 2015/2014, older than maxage
            self.assertEqual(['Sendgrid', '101domain Registrar'], h.data('WEBSERVER_TECHNOLOGY'))
            for e in h.emitted('WEBSERVER_TECHNOLOGY'):
                self.assertEqual('hotelscombined.com', e.sourceEvent.data)

    def test_handleEvent_maxage_filters_technologies(self):
        with self.harness(maxage=30) as h:
            h.route(DOMAIN_API, json=fixture_json('sfp_builtwith/domain_hotelscombined.com.json'))
            h.route(REL_API, json={'Relationships': [], 'Errors': []})
            self.run_at_now(h, 'DOMAIN_NAME', 'hotelscombined.com')
            self.assertEqual([], h.data('WEBSERVER_TECHNOLOGY'))

    def test_handleEvent_relationships_follow_pages_and_emit_affiliates(self):
        with self.harness(target_value='example.com') as h:
            h.route(DOMAIN_API + r'example\.com$', json={'Results': [], 'Errors': []})
            h.route(REL_API + r'example\.com&IP=yes&PAGE=1$', json=fixture_json('sfp_builtwith/relationships_example.com_page1.json'))
            h.route(REL_API + r'example\.com&IP=yes&PAGE=2$', text=fixture_text('sfp_builtwith/relationships_example.com.json'))

            self.run_at_now(h, 'DOMAIN_NAME', 'example.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual(3, len(h.requests))
            self.assertEqual(['GTM: GTM-ABC123', 'UA: 123456'], h.data('WEB_ANALYTICS_ID'))
            self.assertEqual(['93.184.215.14'], h.data('IP_ADDRESS'))
            self.assertEqual(['related-example.com', 'other-example.net', 'related-example.com'],
                             h.data('AFFILIATE_INTERNET_NAME'))
            gtm = h.emitted('WEB_ANALYTICS_ID')[0]
            for e in h.emitted('AFFILIATE_INTERNET_NAME')[:2]:
                self.assertIs(gtm, e.sourceEvent)
            self.assertEqual(['related-example.com', 'other-example.net', 'related-example.com'],
                             h.data('AFFILIATE_DOMAIN_NAME'))

    def test_handleEvent_ip_identifier_with_hostname_value(self):
        rel = {'Relationships': [{'Domain': 'example.com', 'Identifiers': [
            {'Value': 'www.example.com.', 'Type': 'ip', 'Last': (NOW - 86400) * 1000},
            {'Value': 'cohost.example.net', 'Type': 'ip', 'Last': (NOW - 86400) * 1000},
        ]}], 'Errors': []}
        with self.harness(target_value='example.com', maxage=30) as h:
            h.route(DOMAIN_API, json={'Results': [], 'Errors': []})
            h.route(REL_API, json=rel)
            self.run_at_now(h, 'DOMAIN_NAME', 'example.com')
            self.assertEqual(['www.example.com'], h.data('INTERNET_NAME'))
            self.assertEqual(['cohost.example.net'], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_fatal_api_errors_set_errorState_and_stop(self):
        for fixture in ['api_key_incorrect.json', 'out_of_credits.json']:
            with self.subTest(fixture=fixture):
                with self.harness() as h:
                    h.route(r'^https://api\.builtwith\.com/', text=fixture_text(f'sfp_builtwith/{fixture}'))
                    self.run_at_now(h, 'DOMAIN_NAME', 'hotelscombined.com')
                    self.run_at_now(h, 'DOMAIN_NAME', 'example.com')
                    self.assertEqual([], h.emitted())
                    self.assertTrue(h.module.errorState)
                    self.assertEqual(1, len(h.requests))

    def test_handleEvent_nonfatal_errors_and_bad_bodies_emit_nothing(self):
        for code, body in [(200, fixture_text('sfp_builtwith/invalid_domain.json')), (200, 'not json'),
                           (200, '[]'), (404, ''), (500, 'oops')]:
            with self.subTest(code=code, body=body[:20]):
                with self.harness() as h:
                    h.route(r'^https://api\.builtwith\.com/', text=body, code=code)
                    self.run_at_now(h, 'DOMAIN_NAME', 'hotelscombined.com')
                    self.assertEqual([], h.emitted())
                    self.assertFalse(h.module.errorState)
                    self.assertEqual(2, len(h.requests))

    def test_handleEvent_identifier_spanning_pages_is_merged(self):
        # "Identifiers can span pages. Merge by identifier Type/Value and match Domain." (api.builtwith.com/llms.txt)
        last = (NOW - 86400) * 1000

        def page(n, matches, more):
            return {'Relationships': [{'Domain': 'example.com', 'Identifiers': [
                {'Value': 'GTM-ABC123', 'Type': 'GTM', 'First': last, 'Last': last,
                 'Matches': [{'Domain': d, 'First': last, 'Last': last, 'Overlap': True} for d in matches]}]}],
                'more_results': more, 'results': 1001, 'max_per_page': 1000, 'page': n,
                'next_page': n + 1 if more else 0, 'Errors': []}

        with self.harness(target_value='example.com', maxage=30) as h:
            h.route(DOMAIN_API, json={'Results': [], 'Errors': []})
            h.route(REL_API + r'example\.com&IP=yes&PAGE=1$', json=page(1, ['a-example.com', 'b-example.com'], True))
            h.route(REL_API + r'example\.com&IP=yes&PAGE=2$', json=page(2, ['b-example.com', 'c-example.com'], False))

            self.run_at_now(h, 'DOMAIN_NAME', 'example.com')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['GTM: GTM-ABC123'], h.data('WEB_ANALYTICS_ID'))
            self.assertEqual(['a-example.com', 'b-example.com', 'c-example.com'], h.data('AFFILIATE_INTERNET_NAME'))
            gtm = h.emitted('WEB_ANALYTICS_ID')[0]
            for e in h.emitted('AFFILIATE_INTERNET_NAME'):
                self.assertIs(gtm, e.sourceEvent)

    def test_queryRelationships_stops_when_next_page_is_zero(self):
        rel = fixture_json('sfp_builtwith/relationships_example.com_page1.json')
        rel['next_page'] = 0  # more_results without a next page: nothing to follow
        with self.harness(target_value='example.com') as h:
            h.route(REL_API, json=rel)
            self.assertEqual(1, len(h.module.queryRelationships('example.com')))
            self.assertEqual(1, len(h.requests))
