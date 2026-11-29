# Fixtures (test/unit/modules/fixtures/sfp_socialprofiles/cse_*.json), built 2026-11-29 in the shape of the
# documented Custom Search JSON API Search resource (developers.google.com/custom-search/v1/reference/rest/v1/Search).
# No API key was available and no real person was searched: "Jane Example" and her profile links are placeholders.
# cse_instagram_bio.json is cse_instagram.json with a bio snippet that names the employer.
#
# searxng_*.json are SearXNG /search?format=json replies for the same searches, built with SearXNG's own
# serialisation (provenance in test_spiderfoot_search.py).
#
# Searches go through spiderfoot.search (SearXNG, MojeekSearch or GoogleSearch, tested in test_spiderfoot_search.py).
import datetime
import json
import unittest
from unittest import mock

from modules.sfp_socialprofiles import sfp_socialprofiles, sites
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from spiderfoot.search import GoogleSearch
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

CSE = r'https://www.googleapis.com/customsearch/v1'
SX = r'https://searx\.example\.org/search'
MJ = r'^https://api\.mojeek\.com/search\?'
PROFILES = [
    'Facebook: <SFURL>https://www.facebook.com/jane.example.123</SFURL>',
    'LinkedIn: <SFURL>https://www.linkedin.com/in/jane-example-0a1b2c</SFURL>',
    'Twitter: <SFURL>https://x.com/janeexample</SFURL>',
    'Instagram: <SFURL>https://www.instagram.com/jane.example</SFURL>',
]


class TestModuleSocialprofiles(unittest.TestCase):

    def test_opts(self):
        module = sfp_socialprofiles()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_socialprofiles()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_socialprofiles()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_socialprofiles()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_socialprofiles()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'HUMAN_NAME'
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

    def harness(self, target='spiderfoot.net', target_type='INTERNET_NAME', **opts):
        return ModuleHarness(sfp_socialprofiles, self.default_options,
                             opts=dict(self.default_options, _internettlds=['com', 'net', 'org'], **opts),
                             target_value=target, target_type=target_type)

    def route_search(self, h, instagram='cse_instagram.json'):
        for site, fixture in [('facebook', 'cse_facebook.json'), ('linkedin', 'cse_linkedin.json'),
                              ('x', 'cse_x.json'), ('instagram', instagram)]:
            h.route(rf'^{CSE}\?q=%22Jane%20Example%22%20site%3A{site}\.com&', json=fixture_json(f'sfp_socialprofiles/{fixture}'))

    def test_profiles_found_in_search_results(self):
        with self.harness(target='Jane Example', target_type='HUMAN_NAME', google_api_key='k', tighten=False) as h:
            self.route_search(h)
            events = h.run('HUMAN_NAME', 'Jane Example')

            self.assertEqual(PROFILES, h.data('SOCIAL_MEDIA'))
            # One RAW_RIR_DATA per site searched; /public/, /search and /p/ pages are not profiles.
            self.assertEqual(['RAW_RIR_DATA', 'SOCIAL_MEDIA'] * 4, [e.eventType for e in events])
            raw = json.loads(h.data('RAW_RIR_DATA')[1])
            self.assertEqual('"Jane Example" site:linkedin.com', raw['query'])
            self.assertEqual('Jane Example - SpiderFoot | LinkedIn', raw['items'][0]['title'])
            self.assertEqual(4, len(h.requests))
            self.assertTrue(all(u.startswith(CSE + '?q=') and u.endswith('&cx=013611106330597893267%3Atfgl3wxdtbp&key=k')
                                for u in h.urls()))
            self.assertEqual([], h.unmatched)

    def test_tighten_confirms_from_the_search_result_or_the_page(self):
        with self.harness(google_api_key='k', tighten=True) as h:
            self.route_search(h)
            h.route(r'^https://www\.facebook\.com/jane\.example\.123$', text='<html>Jane Example works at SpiderFoot (spiderfoot.net)</html>')
            h.route(r'^https://x\.com/janeexample$', text='<html>Jane Example (@janeexample) on X</html>')
            h.run('HUMAN_NAME', 'Jane Example')

            # Facebook: confirmed by its page. LinkedIn: by its search result title, without a
            # request (it answers HTTP 999). X: neither mentions the target. Instagram: its result
            # has no keyword and the page is a login wall, so it is not fetched.
            self.assertEqual([PROFILES[0], PROFILES[1]], h.data('SOCIAL_MEDIA'))
            fetched = [u for u in h.urls() if 'googleapis' not in u]
            self.assertEqual(['https://www.facebook.com/jane.example.123', 'https://x.com/janeexample'], fetched)
            self.assertEqual([], h.unmatched)
            # Profile pages are fetched with TLS verification on.
            self.assertTrue(all(r.get('verify', True) for r in h.requests))

    def test_tighten_confirms_instagram_from_its_bio_snippet(self):
        with self.harness(google_api_key='k', tighten=True) as h:
            self.route_search(h, instagram='cse_instagram_bio.json')
            h.route(r'^https://(www\.facebook|x)\.com/', text='<html>nothing here</html>')
            h.run('HUMAN_NAME', 'Jane Example')
            self.assertEqual([PROFILES[1], PROFILES[3]], h.data('SOCIAL_MEDIA'))
            self.assertFalse(any('instagram.com' in u for u in h.urls() if 'googleapis' not in u))

    def test_tighten_rejects_blocked_and_login_pages(self):
        with self.harness(google_api_key='k', tighten=True) as h:
            self.route_search(h)
            # The login page quotes the requested URL, keyword included.
            h.route(r'^https://www\.facebook\.com/', text='<html>Log in <a href="?next=spiderfoot">x</a></html>',
                    realurl='https://www.facebook.com/login/?next=https%3A%2F%2Fwww.facebook.com%2Fjane.example.123')
            h.route(r'^https://x\.com/', text='<html>spiderfoot</html>', code=403)
            h.run('HUMAN_NAME', 'Jane Example')
            self.assertEqual([PROFILES[1]], h.data('SOCIAL_MEDIA'))

    def test_keyword_must_be_a_whole_word(self):
        with self.harness(google_api_key='k', tighten=True) as h:
            h.route(CSE, json={'items': [
                {'link': 'https://www.linkedin.com/in/a', 'title': 'A - NotSpiderFoot | LinkedIn'},
                {'link': 'https://www.linkedin.com/in/b', 'title': 'B - spiderfoots | LinkedIn'},
                {'link': 'https://www.linkedin.com/in/c', 'title': 'C', 'snippet': 'Works at SpiderFoot.'},
            ]})
            h.run('HUMAN_NAME', 'Jane Example')
            self.assertEqual(['LinkedIn: <SFURL>https://www.linkedin.com/in/c</SFURL>'], h.data('SOCIAL_MEDIA'))

    def test_profile_url_patterns(self):
        cases = {
            'Facebook': [
                ('https://www.facebook.com/jane.example.123/', 'https://www.facebook.com/jane.example.123'),
                ('https://m.facebook.com/jane.example?locale=de_DE', 'https://m.facebook.com/jane.example'),
                ('https://www.facebook.com/profile.php?id=100012345', 'https://www.facebook.com/profile.php?id=100012345'),
                ('https://www.facebook.com/profile.php?id=100012345&sk=about', 'https://www.facebook.com/profile.php?id=100012345'),
                ('https://www.facebook.com/profile.php?id=abc', None),
                ('https://www.facebook.com/people/Jane-Example/100012345/', 'https://www.facebook.com/people/Jane-Example/100012345'),
                ('https://www.facebook.com/public/Jane-Example', None),
                ('https://www.facebook.com/groups/12345', None),
                ('https://www.facebook.com/jane.example/posts/1', None),
                ('https://www.facebook.com/profile.php', None),
                ('https://notfacebook.com/jane', None),
            ],
            'LinkedIn': [
                ('https://www.linkedin.com/in/jane-example-0a1b2c', 'https://www.linkedin.com/in/jane-example-0a1b2c'),
                ('https://uk.linkedin.com/in/jane-example/de?trk=x', 'https://uk.linkedin.com/in/jane-example'),
                ('https://www.linkedin.com/in/j%C3%B6rg-example', 'https://www.linkedin.com/in/jörg-example'),
                ('https://www.linkedin.com/company/spiderfoot', None),
                ('https://www.linkedin.com/posts/jane_example-activity-1', None),
                ('https://www.linkedin.com/pub/dir/Jane/Example', None),
            ],
            'Twitter': [
                ('https://x.com/janeexample', 'https://x.com/janeexample'),
                ('https://twitter.com/janeexample/', 'https://twitter.com/janeexample'),
                ('https://x.com/janeexample/status/1', None),
                ('https://x.com/search?q=jane', None),
                ('https://x.com/i', None),
            ],
            'Instagram': [
                ('https://www.instagram.com/jane.example/', 'https://www.instagram.com/jane.example'),
                ('https://www.instagram.com/p/Cxyz123abc/', None),
                ('https://www.instagram.com/accounts/login/', None),
                ('https://www.instagram.com/reel/Cxyz/', None),
            ],
        }
        for site, urls in cases.items():
            for url, expected in urls:
                with self.subTest(site=site, url=url):
                    with self.harness(google_api_key='k', tighten=False) as h:
                        domain = sites[site]['domain'].replace('.', r'\.')
                        h.route(rf'site%3A{domain}&', json={'items': [{'link': url}]})
                        h.run('HUMAN_NAME', 'Jane Example')
                        self.assertEqual([f'{site}: <SFURL>{expected}</SFURL>'] if expected else [], h.data('SOCIAL_MEDIA'))

    def test_stale_bing_method_falls_back_to_google(self):
        # 'bing' was the default, so saved configurations still have it.
        with self.harness(target='Jane Example', target_type='HUMAN_NAME', method='bing', google_api_key='k', tighten=False) as h:
            infos = []
            h.module.info = infos.append
            self.route_search(h)
            h.run('HUMAN_NAME', 'Jane Example')
            h.run('HUMAN_NAME', 'John Example')
            self.assertFalse(h.module.errorState)
            self.assertEqual(8, len(h.requests))
            self.assertTrue(all(u.startswith(CSE + '?') for u in h.urls()))
            self.assertEqual(4, len(h.data('SOCIAL_MEDIA')))
            self.assertEqual(1, len([i for i in infos if 'no longer available' in i]))

    def test_bing_method_without_google_key_sets_errorState(self):
        with self.harness(method='bing') as h:
            self.assertEqual([], h.run('HUMAN_NAME', 'Jane Example'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)

    def test_name_is_url_encoded_in_the_query(self):
        with self.harness(google_api_key='k', tighten=False) as h:
            h.route(CSE, json={'kind': 'customsearch#search'})
            h.run('HUMAN_NAME', 'Jane & Joe #1')
            h.run('HUMAN_NAME', 'Jane "JJ" Example')
            self.assertEqual(8, len(h.requests))
            self.assertTrue(h.urls()[0].startswith(f'{CSE}?q=%22Jane%20%26%20Joe%20%231%22%20site%3Afacebook.com&cx='))
            # A quote in the name would close the phrase early.
            self.assertTrue(h.urls()[4].startswith(f'{CSE}?q=%22Jane%20JJ%20Example%22%20site%3Afacebook.com&cx='))

    def test_no_google_key_sets_errorState_without_requests(self):
        with self.harness() as h:
            self.assertEqual([], h.run('HUMAN_NAME', 'Jane Example'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)

    def test_bad_key_sets_errorState_after_one_request(self):
        with self.harness(google_api_key='bad', tighten=False) as h:
            errors = []
            h.module.error = errors.append
            h.route(CSE, json=fixture_json('sfp_googlesearch/error_invalid_key.json'), code=400)
            self.assertEqual([], h.run('HUMAN_NAME', 'Jane Example'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
            self.assertIn('API_KEY_INVALID', errors[0])
            self.assertEqual([], h.run('HUMAN_NAME', 'John Example'))
            self.assertEqual(1, len(h.requests))

    def test_quota_exhaustion_sets_errorState(self):
        with self.harness(google_api_key='k', tighten=False) as h:
            h.module.error = lambda *a, **kw: None
            h.route(r'site%3Afacebook\.com', json=fixture_json('sfp_socialprofiles/cse_facebook.json'))
            h.route(CSE, json=fixture_json('sfp_googlesearch/error_quota_daily.json'), code=429)
            h.run('HUMAN_NAME', 'Jane Example')
            self.assertTrue(h.module.errorState)
            self.assertEqual([PROFILES[0]], h.data('SOCIAL_MEDIA'))
            self.assertEqual(2, len(h.requests))

    def test_transient_errors_skip_only_that_site(self):
        with self.harness(google_api_key='k', tighten=False) as h:
            h.module.error = lambda *a, **kw: None
            h.route(r'site%3Afacebook\.com', json={'error': {'code': 500, 'status': 'INTERNAL'}}, code=500)
            h.route(r'site%3Alinkedin\.com', text='<html>', code=200)
            self.route_search(h)
            h.run('HUMAN_NAME', 'Jane Example')
            self.assertFalse(h.module.errorState)
            self.assertEqual([PROFILES[2], PROFILES[3]], h.data('SOCIAL_MEDIA'))
            self.assertEqual(4, len(h.requests))

    def test_profile_reported_once_across_names(self):
        with self.harness(google_api_key='k', tighten=False) as h:
            h.route(r'site%3Alinkedin\.com', json=fixture_json('sfp_socialprofiles/cse_linkedin.json'))
            h.route(CSE, json={'kind': 'customsearch#search'})
            h.run('HUMAN_NAME', 'Jane Example')
            h.run('HUMAN_NAME', 'J. Example')
            self.assertEqual([PROFILES[1]], h.data('SOCIAL_MEDIA'))

    def route_searxng(self, h):
        for site in ['facebook', 'linkedin', 'x', 'instagram']:
            h.route(rf'^{SX}\?q=%22Jane%20Example%22%20site%3A{site}\.com&format=json&pageno=1$',
                    json=fixture_json(f'sfp_socialprofiles/searxng_{site}.json'))

    def test_auto_prefers_your_searxng_instance(self):
        with self.harness(target='Jane Example', target_type='HUMAN_NAME', tighten=False,
                          searxng_url='https://searx.example.org/', google_api_key='k', mojeek_api_key='m') as h:
            self.route_searxng(h)
            events = h.run('HUMAN_NAME', 'Jane Example')
            self.assertEqual(PROFILES, h.data('SOCIAL_MEDIA'))
            self.assertEqual(['RAW_RIR_DATA', 'SOCIAL_MEDIA'] * 4, [e.eventType for e in events])
            self.assertEqual('searxng', json.loads(h.data('RAW_RIR_DATA')[0])['provider'])
            self.assertEqual(4, len(h.requests))
            self.assertEqual([], h.unmatched)
            self.assertEqual('SearXNG', h.module.__dataSource__)

    def test_searxng_engines_and_proxy_credentials(self):
        with self.harness(tighten=False, searxng_url='https://searx.example.org', searxng_engines='duckduckgo, mojeek',
                          searxng_auth_header_secret='X-Proxy-Token: tok-0123456789', searxng_username='u',
                          searxng_password='p-0123456789') as h:
            h.route(SX, json=fixture_json('sfp_socialprofiles/searxng_linkedin.json'))
            h.run('HUMAN_NAME', 'Jane Example')
            self.assertTrue(all(u.endswith('&engines=duckduckgo%2Cmojeek') for u in h.urls()))
            self.assertEqual('tok-0123456789', h.requests[0]['headers']['X-Proxy-Token'])
            self.assertTrue(h.requests[0]['headers']['Authorization'].startswith('Basic '))
            self.assertFalse(any('p-0123456789' in e.data or 'tok-0123456789' in e.data for e in h.events))

    def test_auto_uses_mojeek_before_google(self):
        reply = {'response': {'status': 'OK', 'head': {'results': 1, 'start': 1, 'return': 1},
                              'results': [{'url': 'https://www.linkedin.com/in/jane-example-0a1b2c',
                                           'title': 'Jane Example - SpiderFoot | LinkedIn', 'desc': 'Engineer.'}]}}
        with self.harness(tighten=False, google_api_key='k', mojeek_api_key='m') as h:
            h.route(MJ, json=reply)
            h.run('HUMAN_NAME', 'Jane Example')
            self.assertEqual([PROFILES[1]], h.data('SOCIAL_MEDIA'))
            self.assertEqual(4, len(h.requests))
            self.assertTrue(all(u.startswith('https://api.mojeek.com/search?q=%22Jane%20Example%22%20site%3A') for u in h.urls()))

    def test_a_named_method_uses_only_that_provider(self):
        with self.harness(tighten=False, method='google', searxng_url='https://searx.example.org', google_api_key='k') as h:
            h.route(CSE, json={'kind': 'customsearch#search'})
            h.run('HUMAN_NAME', 'Jane Example')
            # One Google request per site, and none to SearXNG although it is set up too.
            self.assertEqual([f"{CSE}?q=%22Jane%20Example%22%20site%3A{site}&cx=013611106330597893267%3Atfgl3wxdtbp&key=k"
                              for site in ('facebook.com', 'linkedin.com', 'x.com', 'instagram.com')], h.urls())
            self.assertEqual([], h.unmatched)

    def test_a_named_method_that_is_not_set_up_sets_errorState(self):
        with self.harness(method='searxng', google_api_key='k') as h:
            errors = []
            h.module.error = errors.append
            self.assertEqual([], h.run('HUMAN_NAME', 'Jane Example'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
            self.assertIn("search method 'searxng', but no SearXNG instance URL set", errors[0])

    def test_a_misconfigured_searxng_is_reported_and_skipped(self):
        with self.harness(tighten=False, searxng_url='searx.example.org', google_api_key='k') as h:
            errors = []
            h.module.error = errors.append
            h.route(CSE, json={'kind': 'customsearch#search'})
            h.run('HUMAN_NAME', 'Jane Example')
            self.assertIn('SearXNG is set up but cannot be used: the SearXNG URL must start with http:// or https://', errors[0])
            self.assertFalse(h.module.errorState)
            self.assertTrue(all(u.startswith(CSE + '?') for u in h.urls()))

    def test_google_alone_after_its_shutdown_sets_errorState(self):
        with self.harness(google_api_key='k') as h, \
                mock.patch.object(GoogleSearch, 'today', staticmethod(lambda: datetime.date(2027, 1, 2))):
            errors = []
            h.module.error = errors.append
            self.assertEqual([], h.run('HUMAN_NAME', 'Jane Example'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)
            self.assertIn('Google discontinued the Custom Search JSON API on 2027-01-01: set searxng_url or mojeek_api_key', errors[0])

    def test_searxng_limiter_sets_errorState_after_one_request(self):
        with self.harness(searxng_url='https://searx.example.org') as h:
            errors = []
            h.module.error = errors.append
            h.route(SX, text=fixture_text('sfp_searxng/limiter_429.txt'), code=429)
            self.assertEqual([], h.run('HUMAN_NAME', 'Jane Example'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
            self.assertIn('pass_ip in limiter.toml', errors[0])

    def test_auto_moves_on_when_searxng_refuses_spiderfoot(self):
        with self.harness(target='Jane Example', target_type='HUMAN_NAME', tighten=False,
                          searxng_url='https://searx.example.org', google_api_key='k') as h:
            errors = []
            h.module.error = errors.append
            h.route(SX, text=fixture_text('sfp_searxng/forbidden_403.html'), code=403)
            self.route_search(h)
            events = h.run('HUMAN_NAME', 'Jane Example')
            self.assertFalse(h.module.errorState)
            self.assertEqual(PROFILES, h.data('SOCIAL_MEDIA'))
            self.assertEqual(['RAW_RIR_DATA', 'SOCIAL_MEDIA'] * 4, [e.eventType for e in events])
            # One refused SearXNG request, then every site through Google, Facebook included.
            self.assertTrue(h.urls()[0].startswith('https://searx.example.org/search?'))
            self.assertEqual(4, sum(u.startswith(CSE) for u in h.urls()))
            self.assertEqual(5, len(h.requests))
            self.assertEqual(1, len(errors))
            self.assertIn('does not allow format=json', errors[0])
            self.assertIn('using Google Programmable Search for the rest of this scan', errors[0])
            self.assertEqual('Google Programmable Search', h.module.__dataSource__)

    def test_a_named_method_does_not_move_on(self):
        with self.harness(method='searxng', searxng_url='https://searx.example.org', google_api_key='k') as h:
            errors = []
            h.module.error = errors.append
            h.route(SX, text=fixture_text('sfp_searxng/forbidden_403.html'), code=403)
            self.assertEqual([], h.run('HUMAN_NAME', 'Jane Example'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
            self.assertIn('not searching again during this scan', errors[0])

    def test_no_provider_names_all_three(self):
        with self.harness() as h:
            errors = []
            h.module.error = errors.append
            h.run('HUMAN_NAME', 'Jane Example')
            self.assertIn('set searxng_url (your own SearXNG instance), mojeek_api_key or google_api_key', errors[0])
