# Fixtures, all real responses from the DuckDuckGo Instant Answer API captured
# 2026-11-29 (the API answers with HTTP 202), trimmed to the fields the module reads:
#   fixtures/sfp_duckduckgo/google.com.json: https://api.duckduckgo.com/?q=google.com&format=json&no_html=1
#   fixtures/sfp_duckduckgo/mercury_disambiguation.json: https://api.duckduckgo.com/?q=mercury&format=json&no_html=1
#       (a "D" disambiguation answer with grouped RelatedTopics, trimmed to two plain topics and one group)
#   fixtures/sfp_duckduckgo/spiderfoot.net_empty.json: https://api.duckduckgo.com/?q=spiderfoot.net&format=json&pretty=1
import unittest

from modules.sfp_duckduckgo import sfp_duckduckgo
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', '// ===END ICANN DOMAINS===']


class TestModuleDuckduckgo(unittest.TestCase):

    def test_opts(self):
        module = sfp_duckduckgo()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_duckduckgo()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_duckduckgo()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_duckduckgo()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target='google.com', **opts):
        return ModuleHarness(sfp_duckduckgo, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, **opts},
                             target_value=target, target_type='INTERNET_NAME')

    def test_handleEvent_domain_emits_abstract_and_categories(self):
        fixture = fixture_json('sfp_duckduckgo/google.com.json')
        with self.harness() as h:
            h.route(r'api\.duckduckgo\.com/\?q=google\.com&format=json', json=fixture, code=202)
            h.run('DOMAIN_NAME', 'google.com')

            self.assertEqual({'DESCRIPTION_ABSTRACT', 'DESCRIPTION_CATEGORY'}, h.types())
            self.assertEqual([fixture['AbstractText']], h.data('DESCRIPTION_ABSTRACT'))
            self.assertTrue(h.data('DESCRIPTION_ABSTRACT')[0].startswith('Google Search is a search engine operated by Google.'))
            self.assertEqual([
                'Google Search Category',
                'Websites which mirror Wikipedia',
                'Music search engines',
                'Alphabet Inc.',
                'Google services',
                'Multilingual websites',
                'Internet search engines',
            ], h.data('DESCRIPTION_CATEGORY'))

    def test_handleEvent_affiliate_looks_up_registered_domain(self):
        fixture = fixture_json('sfp_duckduckgo/google.com.json')
        with self.harness(target='spiderfoot.net') as h:
            h.route(r'api\.duckduckgo\.com/\?q=google\.com&', json=fixture, code=202)
            h.run('AFFILIATE_INTERNET_NAME', 'www.google.com')

            self.assertIn('q=google.com&', h.urls()[0])
            self.assertEqual({'AFFILIATE_DESCRIPTION_ABSTRACT', 'AFFILIATE_DESCRIPTION_CATEGORY'}, h.types())
            self.assertEqual(7, len(h.data('AFFILIATE_DESCRIPTION_CATEGORY')))

    def test_handleEvent_disambiguation_topics_are_flattened(self):
        with self.harness(target='mercury.com') as h:
            h.route(r'api\.duckduckgo\.com/', json=fixture_json('sfp_duckduckgo/mercury_disambiguation.json'), code=202)
            h.run('INTERNET_NAME', 'mercury.com')

            self.assertEqual([], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual([
                'Mercury (planet) The first planet from the Sun and the smallest in the Solar System.',
                'Mercury (element) A chemical element; it has symbol Hg and atomic number 80. It is commonly known as quicksilver.',
                'Mercury (programming language) A functional logic programming language made for real-world uses.',
                'Mercury (metadata search system) A distributed metadata management, data discovery and access system.',
            ], h.data('DESCRIPTION_CATEGORY'))

    def test_handleEvent_no_instant_answer_emits_nothing(self):
        with self.harness(target='spiderfoot.net') as h:
            h.route(r'api\.duckduckgo\.com/', text=fixture_text('sfp_duckduckgo/spiderfoot.net_empty.json'), code=202)
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(r'api\.duckduckgo\.com/', text='<html>rate limited</html>', code=202)
            self.assertEqual([], h.run('DOMAIN_NAME', 'google.com'))

    def test_handleEvent_http_error_emits_nothing(self):
        with self.harness() as h:
            h.route(r'api\.duckduckgo\.com/', json=fixture_json('sfp_duckduckgo/google.com.json'), code=500)
            self.assertEqual([], h.run('DOMAIN_NAME', 'google.com'))

    def test_handleEvent_unreachable_emits_nothing(self):
        with self.harness() as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'google.com'))
            self.assertEqual(1, len(h.unmatched))

    def test_handleEvent_json_without_heading_key_emits_nothing(self):
        with self.harness() as h:
            h.route(r'api\.duckduckgo\.com/', json={'AbstractText': 'orphan text'}, code=202)
            self.assertEqual([], h.run('DOMAIN_NAME', 'google.com'))
