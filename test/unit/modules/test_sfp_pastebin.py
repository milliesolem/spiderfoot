# Fixtures (sfp_pastebin/), written on 2026-11-29:
#   cse_results.json - a Custom Search JSON API response in the documented
#   customsearch#search shape (https://developers.google.com/custom-search/v1/reference/rest/v1/cse/list),
#   listing a paste page, a /raw/ paste link, a user page and a look-alike host.
#   paste_match.txt / paste_nomatch.txt - synthetic paste bodies. Their
#   transport matches a live probe of https://pastebin.com/raw/<id>, which
#   answered 200 text/plain (and 404 for an unknown id).
#
#   searxng_results.json - the same search as a SearXNG /search?format=json reply, built with SearXNG's own
#   serialisation (provenance in test_spiderfoot_search.py), with a look-alike host.
#
# The tests go through the real spiderfoot.search providers, so the
# request they build and the result parsing are exercised too; error
# replies come from fixtures/sfp_googlesearch/ and fixtures/sfp_searxng/
# (provenance in test_spiderfoot_search.py).
import datetime
import unittest
from unittest import mock

from modules.sfp_pastebin import sfp_pastebin
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from spiderfoot.search import GoogleSearch
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

OPTS = {'api_key': 'gkey', '_fetchtimeout': 5, '_useragent': 'SpiderFoot'}
CSE = r'^https://www\.googleapis\.com/customsearch/v1\?q='
MATCH = fixture_text('sfp_pastebin/paste_match.txt')
NOMATCH = fixture_text('sfp_pastebin/paste_nomatch.txt')


class TestModulePastebin(unittest.TestCase):

    def test_opts(self):
        module = sfp_pastebin()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_pastebin()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_pastebin()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_pastebin()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_pastebin()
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

    def harness(self, opts=None):
        return ModuleHarness(sfp_pastebin, self.default_options, opts={**OPTS, **(opts or {})})

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(opts={'api_key': ''}) as h:
            events = h.run('DOMAIN_NAME', 'spiderfoot.net')
        self.assertEqual([], events)
        self.assertEqual([], h.requests)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_finds_pastes_mentioning_target(self):
        with self.harness() as h:
            h.route(CSE, json=fixture_json('sfp_pastebin/cse_results.json'))
            h.route(r'^https://pastebin\.com/raw/Ab3dE6gH$', text=MATCH, headers={'Content-Type': 'text/plain; charset=utf-8'})
            h.route(r'^https://pastebin\.com/raw/Zz9yX8wV$', text=NOMATCH, headers={'Content-Type': 'text/plain; charset=utf-8'})
            events = h.run('DOMAIN_NAME', 'spiderfoot.net')

        self.assertEqual([
            ('LEAKSITE_URL', 'https://pastebin.com/Ab3dE6gH'),
            ('LEAKSITE_CONTENT', MATCH),
        ], [(e.eventType, e.data) for e in events])
        self.assertIs(events[0], events[1].sourceEvent)

        self.assertEqual('https://www.googleapis.com/customsearch/v1?q=site%3Apastebin.com%20%22spiderfoot.net%22'
                         '&cx=013611106330597893267%3Atfgl3wxdtbp&key=gkey', h.urls()[0])
        # Only the two paste ids are fetched, raw, and never the user page or look-alike host
        self.assertEqual(['https://pastebin.com/raw/Ab3dE6gH', 'https://pastebin.com/raw/Zz9yX8wV'], h.urls()[1:])
        self.assertEqual([], h.unmatched)

    def test_handleEvent_matches_term_at_start_of_paste(self):
        with self.harness() as h:
            h.route(CSE, json={'items': [{'link': 'https://pastebin.com/Ab3dE6gH'}]})
            h.route(r'pastebin\.com/raw/', text='ops@spiderfoot.net leaked')
            events = h.run('EMAILADDR', 'ops@spiderfoot.net')
        self.assertEqual(['https://pastebin.com/Ab3dE6gH'], h.data('LEAKSITE_URL'))
        self.assertEqual(2, len(events))

    def test_handleEvent_paste_seen_once(self):
        with self.harness() as h:
            h.route(CSE, json={'items': [{'link': 'https://pastebin.com/Ab3dE6gH'}, {'link': 'https://pastebin.com/raw/Ab3dE6gH'}]})
            h.route(r'pastebin\.com/raw/', text=MATCH)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            h.run('INTERNET_NAME', 'mail.spiderfoot.net')
        self.assertEqual(1, len([u for u in h.urls() if '/raw/' in u]))
        self.assertEqual(['https://pastebin.com/Ab3dE6gH'], h.data('LEAKSITE_URL'))

    def test_handleEvent_no_results_or_transient_failures_emit_nothing(self):
        cases = [
            ('no items', dict(json={'kind': 'customsearch#search', 'searchInformation': {'totalResults': '0'}})),
            ('server error', dict(json={'error': {'code': 503, 'status': 'UNAVAILABLE'}}, code=503)),
            ('malformed json', dict(text='<html>oops</html>')),
        ]
        for name, kwargs in cases:
            with self.subTest(case=name):
                with self.harness() as h:
                    h.module.error = lambda *a, **kw: None
                    h.route(CSE, **kwargs)
                    events = h.run('DOMAIN_NAME', 'spiderfoot.net')
                    self.assertFalse(h.module.errorState)
                    # The next term is still searched.
                    h.run('EMAILADDR', 'ops@spiderfoot.net')
                self.assertEqual([], events)
                self.assertEqual(2, len(h.requests))

    def test_handleEvent_bad_key_or_quota_sets_errorState(self):
        cases = [
            ('invalid key', 'sfp_googlesearch/error_invalid_key.json', 400, 'API_KEY_INVALID'),
            ('no access', 'sfp_googlesearch/error_no_key.json', 403, 'ACCESS_DENIED'),
            ('daily quota', 'sfp_googlesearch/error_quota_daily.json', 429, 'Queries per day'),
        ]
        for name, fixture, code, reason in cases:
            with self.subTest(case=name):
                with self.harness() as h:
                    errors = []
                    h.module.error = errors.append
                    h.route(CSE, json=fixture_json(fixture), code=code)
                    self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
                    self.assertTrue(h.module.errorState)
                    self.assertIn(reason, errors[0])
                    self.assertNotIn('gkey', errors[0])
                    self.assertEqual([], h.run('EMAILADDR', 'ops@spiderfoot.net'))
                self.assertEqual(1, len(h.requests))

    def test_handleEvent_quote_in_term_does_not_break_the_phrase(self):
        with self.harness() as h:
            h.route(CSE, json={'kind': 'customsearch#search'})
            h.run('EMAILADDR', '"ops"@spiderfoot.net')
        self.assertIn('q=site%3Apastebin.com%20%22ops%40spiderfoot.net%22&', h.urls()[0])

    def test_handleEvent_term_of_only_quotes_makes_no_request(self):
        with self.harness() as h:
            self.assertEqual([], h.run('EMAILADDR', '""'))
        self.assertEqual([], h.requests)

    def test_handleEvent_paste_that_is_not_utf8_is_decoded(self):
        # fetchUrl returns bytes when a body decodes as neither UTF-8 nor ASCII.
        with self.harness() as h:
            h.route(CSE, json={'items': [{'link': 'https://pastebin.com/Ab3dE6gH'}]})
            h.route(r'pastebin\.com/raw/', lambda url, kwargs: {
                'code': '200', 'status': None, 'headers': {}, 'realurl': url,
                'content': b'caf\xe9 login for spiderfoot.net \xff'})
            events = h.run('DOMAIN_NAME', 'spiderfoot.net')
        self.assertEqual(['LEAKSITE_URL', 'LEAKSITE_CONTENT'], [e.eventType for e in events])
        self.assertEqual('caf\ufffd login for spiderfoot.net \ufffd', events[1].data)

    def test_handleEvent_deleted_paste_emits_nothing(self):
        with self.harness() as h:
            h.route(CSE, json={'items': [{'link': 'https://pastebin.com/Ab3dE6gH'}]})
            h.route(r'pastebin\.com/raw/', text='<html>Not Found (#404)</html>', code=404)
            events = h.run('DOMAIN_NAME', 'spiderfoot.net')
        self.assertEqual([], events)

    def test_auto_prefers_your_searxng_instance(self):
        with self.harness(opts={'searxng_url': 'https://searx.example.org', 'mojeek_api_key': 'm'}) as h:
            h.route(r'^https://searx\.example\.org/search\?', json=fixture_json('sfp_pastebin/searxng_results.json'))
            h.route(r'^https://pastebin\.com/raw/Ab3dE6gH$', text=MATCH)
            h.route(r'^https://pastebin\.com/raw/Zz9yX8wV$', text=NOMATCH)
            events = h.run('DOMAIN_NAME', 'spiderfoot.net')
        self.assertEqual([('LEAKSITE_URL', 'https://pastebin.com/Ab3dE6gH'), ('LEAKSITE_CONTENT', MATCH)],
                         [(e.eventType, e.data) for e in events])
        self.assertEqual('https://searx.example.org/search?q=site%3Apastebin.com%20%22spiderfoot.net%22&format=json&pageno=1',
                         h.urls()[0])
        # The user page and the look-alike host are never fetched.
        self.assertEqual(['https://pastebin.com/raw/Ab3dE6gH', 'https://pastebin.com/raw/Zz9yX8wV'], h.urls()[1:])

    def test_auto_uses_mojeek_before_google(self):
        reply = {'response': {'status': 'OK', 'head': {'results': 1, 'start': 1, 'return': 1},
                              'results': [{'url': 'https://pastebin.com/Ab3dE6gH', 'title': 'x', 'desc': 'y'}]}}
        with self.harness(opts={'mojeek_api_key': 'mkey'}) as h:
            h.route(r'^https://api\.mojeek\.com/search\?', json=reply)
            h.route(r'pastebin\.com/raw/', text=MATCH)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
        self.assertEqual('https://api.mojeek.com/search?q=site%3Apastebin.com%20%22spiderfoot.net%22&fmt=json&api_key=mkey',
                         h.urls()[0])
        self.assertEqual(['https://pastebin.com/Ab3dE6gH'], h.data('LEAKSITE_URL'))

    def test_searxng_refusing_json_sets_errorState(self):
        with self.harness(opts={'api_key': '', 'searxng_url': 'https://searx.example.org'}) as h:
            errors = []
            h.module.error = errors.append
            h.route(r'searx\.example\.org', text=fixture_text('sfp_searxng/forbidden_403.html'), code=403)
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertIn('does not allow format=json', errors[0])
            self.assertEqual([], h.run('EMAILADDR', 'ops@spiderfoot.net'))
        self.assertEqual(1, len(h.requests))

    def test_auto_moves_on_when_a_provider_refuses_spiderfoot(self):
        # SearXNG's limiter refuses, the Mojeek key is bad, Google answers.
        with self.harness(opts={'searxng_url': 'https://searx.example.org', 'mojeek_api_key': 'mkey'}) as h:
            errors = []
            h.module.error = errors.append
            h.route(r'^https://searx\.example\.org/', text=fixture_text('sfp_searxng/limiter_429.txt'), code=429)
            h.route(r'^https://api\.mojeek\.com/', json=fixture_json('sfp_mojeek/error_invalid_key.json'))
            h.route(CSE, json=fixture_json('sfp_pastebin/cse_results.json'), times=1)
            h.route(r'pastebin\.com/raw/', text=MATCH)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertFalse(h.module.errorState)
            self.assertTrue(h.data('LEAKSITE_URL'))
            self.assertEqual(['searx.example.org', 'api.mojeek.com', 'www.googleapis.com'],
                             [u.split('/')[2] for u in h.urls()[:3]])
            self.assertEqual(2, len(errors))
            self.assertIn('using Mojeek Search API for the rest of this scan', errors[0])
            self.assertIn('using Google Programmable Search for the rest of this scan', errors[1])
            self.assertFalse(any('mkey' in e or 'gkey' in e for e in errors))
            # The next event goes straight to Google.
            before = len(h.requests)
            h.route(CSE, json={'kind': 'customsearch#search'})
            h.run('EMAILADDR', 'ops@spiderfoot.net')
            self.assertEqual(1, len(h.requests) - before)
            self.assertTrue(h.urls()[-1].startswith('https://www.googleapis.com/'))

    def test_no_provider_sets_errorState(self):
        with self.harness(opts={'api_key': ''}) as h:
            errors = []
            h.module.error = errors.append
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
        self.assertTrue(h.module.errorState)
        self.assertIn('set searxng_url (your own SearXNG instance), mojeek_api_key or api_key (Google, until 2027-01-01)', errors[0])
        self.assertEqual([], h.requests)

    def test_google_alone_after_its_shutdown_sets_errorState(self):
        with self.harness() as h, mock.patch.object(GoogleSearch, 'today', staticmethod(lambda: datetime.date(2027, 1, 1))):
            errors = []
            h.module.error = errors.append
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
        self.assertTrue(h.module.errorState)
        self.assertIn('Google discontinued the Custom Search JSON API on 2027-01-01', errors[0])
        self.assertEqual([], h.requests)
