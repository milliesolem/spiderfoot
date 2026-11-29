# Fixtures (test/unit/modules/fixtures/sfp_searxng/): SearXNG /search?format=json replies built with
# SearXNG's own serialisation, and its 403/429/HTML failure replies; provenance in test_spiderfoot_search.py.
#
# The module goes through spiderfoot.search.SearXNG, whose own tests are in test_spiderfoot_search.py.
import json
import unittest

from modules.sfp_searxng import sfp_searxng
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

SX = r'^https://searx\.example\.org/search\?'
TOKEN = 'tok-0123456789abcdef'
PASSWORD = 'hunter2-hunter2'


class TestModuleSearXNG(unittest.TestCase):

    def test_opts(self):
        module = sfp_searxng()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_searxng()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_searxng()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_searxng()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_url_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_searxng()
        module.setup(sf, dict())

        target = SpiderFootTarget('spiderfoot.net', 'INTERNET_NAME')
        module.setTarget(target)

        evt = SpiderFootEvent('ROOT', 'example data', '', '')
        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def test_the_same_events_and_option_style_as_sfp_googlesearch(self):
        from modules.sfp_googlesearch import sfp_googlesearch
        self.assertEqual(sfp_googlesearch().watchedEvents(), sfp_searxng().watchedEvents())
        self.assertEqual(sfp_googlesearch().producedEvents(), sfp_searxng().producedEvents())
        self.assertIn('max_results', sfp_searxng.opts)
        self.assertEqual('', sfp_searxng.opts['url'])

    def harness(self, **opts):
        return ModuleHarness(sfp_searxng, self.default_options,
                             opts=dict(self.default_options, **{'url': 'https://searx.example.org', **opts}),
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_no_or_bad_url_makes_no_request(self):
        for url, words in [('', 'no SearXNG instance URL set'), ('   ', 'no SearXNG instance URL set'),
                           ('searx.example.org', 'must start with http:// or https://')]:
            with self.subTest(url=url):
                with self.harness(url=url) as h:
                    errors = []
                    h.module.error = errors.append
                    self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
                    self.assertTrue(h.module.errorState)
                    self.assertIn(words, errors[0])
                    self.assertEqual([], h.requests)

    def test_site_search_yields_internal_links(self):
        with self.harness(engines='duckduckgo,mojeek') as h:
            h.route(SX, json=fixture_json('sfp_searxng/search_site_spiderfoot.net.json'))
            events = h.run('INTERNET_NAME', 'spiderfoot.net')

            self.assertEqual(['LINKED_URL_INTERNAL', 'LINKED_URL_INTERNAL', 'RAW_RIR_DATA'], [e.eventType for e in events])
            # notspiderfoot.net and github.com are not the searched host.
            self.assertEqual(['https://www.spiderfoot.net/', 'https://www.spiderfoot.net/documentation/'],
                             h.data('LINKED_URL_INTERNAL'))
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual('searxng', raw['provider'])
            self.assertEqual('site:spiderfoot.net', raw['query'])
            self.assertIn({'url': 'https://notspiderfoot.net/page', 'title': 'Look-alike', 'snippet': 'Not the target.'}, raw['items'])
            self.assertTrue(all(e.sourceEvent.eventType == 'INTERNET_NAME' for e in events))
            self.assertEqual(['https://searx.example.org/search?q=site%3Aspiderfoot.net&format=json&pageno=1'
                              '&engines=duckduckgo%2Cmojeek'], h.urls())

    def test_links_are_reported_once_across_hosts(self):
        with self.harness() as h:
            h.route(SX, json=fixture_json('sfp_searxng/search_site_spiderfoot.net.json'))
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertEqual(2, len(h.requests))

    def test_max_results_pages_through_results(self):
        with self.harness(max_results=30) as h:
            h.route(r'&pageno=1(&|$)', json=fixture_json('sfp_searxng/search_page1.json'))
            h.route(r'&pageno=2(&|$)', json=fixture_json('sfp_searxng/search_page2.json'))
            h.run('INTERNET_NAME', 'spiderfoot.net')
            self.assertEqual(2, len(h.requests))
            self.assertEqual(20, len(h.data('LINKED_URL_INTERNAL')))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_json_disabled_sets_errorState_with_instructions(self):
        with self.harness() as h:
            errors = []
            h.module.error = errors.append
            h.route(SX, text=fixture_text('sfp_searxng/forbidden_403.html'), code=403)
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertIn('Add json to search.formats in its settings.yml', errors[0])
            self.assertEqual([], h.run('INTERNET_NAME', 'www.spiderfoot.net'))
            self.assertEqual(1, len(h.requests))

    def test_limiter_sets_errorState_after_one_request(self):
        with self.harness() as h:
            errors = []
            h.module.error = errors.append
            h.route(SX, text=fixture_text('sfp_searxng/limiter_429.txt'), code=429)
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertIn('pass_ip in limiter.toml', errors[0])
            self.assertEqual(1, len(h.requests))

    def test_transient_failures_skip_only_that_host(self):
        with self.harness() as h:
            errors = []
            h.module.error = errors.append
            h.route(SX, json=fixture_json('sfp_searxng/error_500.json'), code=500, times=1)
            h.route(SX, json=fixture_json('sfp_searxng/search_empty_unresponsive.json'), times=1)
            h.route(SX, json=fixture_json('sfp_searxng/search_site_spiderfoot.net.json'))
            self.assertEqual([], h.run('INTERNET_NAME', 'spiderfoot.net'))
            self.assertEqual([], h.run('INTERNET_NAME', 'api.spiderfoot.net'))
            self.assertFalse(h.module.errorState)
            self.assertIn('search error', errors[0])
            self.assertIn('engines that did not answer', errors[1])
            h.run('INTERNET_NAME', 'www.spiderfoot.net')
            self.assertEqual(['https://www.spiderfoot.net/', 'https://www.spiderfoot.net/documentation/'],
                             h.data('LINKED_URL_INTERNAL'))

    def test_unresponsive_engines_are_reported_once_per_scan(self):
        with self.harness() as h:
            infos = []
            h.module.info = infos.append
            h.route(SX, json=fixture_json('sfp_searxng/search_unresponsive.json'))
            h.run('INTERNET_NAME', 'spiderfoot.net')
            h.run('INTERNET_NAME', 'www.spiderfoot.net')
            self.assertEqual(['SearXNG: engines that did not answer: brave (Suspended: too many requests), google (CAPTCHA)'],
                             [i for i in infos if 'did not answer' in i])
            self.assertEqual(2, len(h.requests))

    def test_proxy_credentials_go_in_headers_only(self):
        with self.harness(auth_header_secret=f'Authorization: Bearer {TOKEN}', username='spider', password=PASSWORD) as h:
            logged = []
            h.module.error = h.module.info = h.module.debug = logged.append
            h.route(SX, json={'error': f'proxy says {TOKEN} {PASSWORD}'}, code=400, times=1)
            h.route(SX, json=fixture_json('sfp_searxng/search_site_spiderfoot.net.json'))
            h.run('INTERNET_NAME', 'api.spiderfoot.net')
            h.run('INTERNET_NAME', 'spiderfoot.net')

            self.assertEqual(f'Bearer {TOKEN}', h.requests[0]['headers']['Authorization'])
            for secret in (TOKEN, PASSWORD):
                self.assertFalse(any(secret in u for u in h.urls()))
                self.assertFalse(any(secret in str(m) for m in logged), logged)
                self.assertFalse(any(secret in e.data for e in h.events))
            self.assertTrue(any('XXX' in str(m) for m in logged))

    def test_proxy_credentials_never_reach_the_log_on_any_failure(self):
        # Every failure reply, with debug logging on, through the module's and sflib's loggers alike.
        echo = {'error': f'Authorization: Bearer {TOKEN} / {PASSWORD}'}
        replies = [
            dict(text=fixture_text('sfp_searxng/forbidden_403.html'), code=403),
            dict(text=fixture_text('sfp_searxng/nginx_403.html'), code=403),
            dict(text='', code=401),
            dict(text=fixture_text('sfp_searxng/limiter_429.txt'), code=429),
            dict(json=echo, code=429, headers={'Retry-After': '0'}),
            dict(text=fixture_text('sfp_searxng/botcheck_anubis.html'), code=200),
            dict(json=echo, code=400),
            dict(json=echo, code=500),
            dict(text='not json', code=200),
        ]
        for reply in replies:
            with self.subTest(code=reply['code']):
                with self.harness(_debug=True, auth_header_secret=f'Authorization: Bearer {TOKEN}',
                                  url=f'https://spider:{PASSWORD}@searx.example.org') as h:
                    h.route(SX, **reply)
                    with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                        h.run('INTERNET_NAME', 'spiderfoot.net')
                    text = '\n'.join(logs.output)
                    self.assertTrue(any(line.startswith('ERROR:') for line in logs.output), text)
                    for secret in (TOKEN, PASSWORD):
                        self.assertNotIn(secret, text)
                        self.assertFalse(any(secret in e.data for e in h.events))
