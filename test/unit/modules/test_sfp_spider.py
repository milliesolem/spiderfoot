# Fixtures (test/unit/modules/fixtures/sfp_spider/), captured 2026-11-29:
#   iana_home.html         https://www.iana.org/ trimmed to its head assets, a few navigation links and the footer
#                          links to pti.icann.org and www.icann.org
#   iana_about.html        https://www.iana.org/about trimmed to the header navigation and the first paragraph
#   iana_robots.txt        https://www.iana.org/robots.txt as served (an empty Disallow, i.e. allow everything)
#   rfc_editor_robots.txt  https://www.rfc-editor.org/robots.txt as served
#   rfc_editor_page.html   the navigation and reference links of https://www.rfc-editor.org/info/rfc9309/,
#                          plus two added links into paths robots.txt disallows
# SET_COOKIE copies the shape of the __cf_bm cookie www.rfc-editor.org sets (value replaced), folded with a
# second cookie the way requests joins repeated Set-Cookie headers.
import unittest
from unittest import mock


from modules.sfp_spider import sfp_spider
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

HTML = {'content-type': 'text/html; charset=UTF-8'}
SET_COOKIE = ('__cf_bm=placeholder-token-1; HttpOnly; SameSite=None; Partitioned; Secure; Path=/; '
              'Domain=rfc-editor.org; Expires=Sun, 29 Nov 2026 07:27:53 GMT, lang=en; Path=/')
RFC_PAGE = 'https://www.rfc-editor.org/info/rfc9309/'


class TestModuleSpider(unittest.TestCase):

    def test_opts(self):
        module = sfp_spider()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_spider()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_spider()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_spider()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target='iana.org', **opts):
        options = dict(self.default_options, start=['https://'], maxlevels=1, maxpages=20)
        options.update(opts)
        return ModuleHarness(sfp_spider, self.default_options, opts=options, target_value=target)

    def iana_routes(self, h):
        h.route(r'^https://www\.iana\.org$', text=fixture_text('sfp_spider/iana_home.html'), headers=HTML)
        h.route(r'^https://www\.iana\.org/about$', text=fixture_text('sfp_spider/iana_about.html'), headers=HTML)
        h.route(r'^https://www\.iana\.org/numbers$', text='<html><body>Not Found</body></html>', code=404,
                headers=HTML)
        h.route(r'\.css$', text='body{margin:0}', headers={'content-type': 'text/css'})
        h.route(r'\.js$', text='/*! jQuery */', headers={'content-type': 'application/javascript'})
        # https://www.iana.org/domains stays unrouted: it fails the way an unreachable page does

    def test_handleEvent_internet_name_spiders_site(self):
        with self.harness() as h:
            self.iana_routes(h)

            h.run('INTERNET_NAME', 'www.iana.org')

            self.assertEqual([
                'https://www.iana.org',
                'https://www.iana.org/about',
                'https://www.iana.org/domains',
                'https://www.iana.org/numbers',
                'https://www.iana.org/static/js/jquery.a8e7cabd4d49.js',
                'https://www.iana.org/static/css/iana_website.68dd615b61e5.css',
                'https://www.iana.org/static/img/bookmark_icon.e14a2530b3e9.ico',
                # found on /about, one level down, reported but not fetched
                'https://www.iana.org/',
                'https://www.iana.org/protocols',
                'https://www.iana.org/static/img/iana-logo-header.426b3ac01d35.svg',
            ], h.data('LINKED_URL_INTERNAL'))
            self.assertEqual(['https://pti.icann.org', 'https://www.icann.org/'], h.data('LINKED_URL_EXTERNAL'))

            codes = [(e.actualSource, e.data) for e in h.emitted('HTTP_CODE')]
            # /domains could not be fetched: no HTTP_CODE "None" for it
            self.assertEqual([
                ('https://www.iana.org', '200'),
                ('https://www.iana.org/about', '200'),
                ('https://www.iana.org/numbers', '404'),
                ('https://www.iana.org/static/js/jquery.a8e7cabd4d49.js', '200'),
                ('https://www.iana.org/static/css/iana_website.68dd615b61e5.css', '200'),
            ], codes)
            self.assertEqual(['text/html;charset=utf-8', 'text/html;charset=utf-8', 'text/html;charset=utf-8',
                              'application/javascript', 'text/css'], h.data('TARGET_WEB_CONTENT_TYPE'))
            self.assertEqual('{"content-type": "text/html; charset=UTF-8"}', h.data('WEBSERVER_HTTPHEADERS')[0])
            self.assertEqual(fixture_text('sfp_spider/iana_home.html'), h.data('TARGET_WEB_CONTENT')[0])
            self.assertEqual({'LINKED_URL_INTERNAL', 'LINKED_URL_EXTERNAL', 'HTTP_CODE', 'WEBSERVER_HTTPHEADERS',
                              'TARGET_WEB_CONTENT_TYPE', 'TARGET_WEB_CONTENT'}, h.types())

            # Content of a page hangs off the event for that page's URL
            about = [e for e in h.emitted('TARGET_WEB_CONTENT') if e.actualSource == 'https://www.iana.org/about'][0]
            self.assertEqual(('LINKED_URL_INTERNAL', 'https://www.iana.org/about'),
                             (about.sourceEvent.eventType, about.sourceEvent.data))
            self.assertEqual('INTERNET_NAME', h.emitted('TARGET_WEB_CONTENT')[0].sourceEvent.eventType)

            # The .ico link is filtered by extension, external links are never fetched
            fetched = h.urls()
            self.assertNotIn('https://www.iana.org/static/img/bookmark_icon.e14a2530b3e9.ico', fetched)
            self.assertFalse(any('icann.org' in u for u in fetched))
            self.assertEqual(['https://www.iana.org/domains'], h.unmatched)
            # Page fetches skip TLS verification and are size limited
            self.assertTrue(all(r['verify'] is False for r in h.requests))
            self.assertEqual(10000000, h.requests[1]['sizeLimit'])

    def test_handleEvent_respects_robots_txt_and_returns_cookies(self):
        with self.harness(target='rfc-editor.org', robotsonly=True) as h:
            h.route(r'^https://www\.rfc-editor\.org/robots\.txt$', text=fixture_text('sfp_spider/rfc_editor_robots.txt'),
                    headers={'content-type': 'text/plain'})
            h.route(r'^https://www\.rfc-editor\.org/info/rfc9309/$', text=fixture_text('sfp_spider/rfc_editor_page.html'),
                    headers={'content-type': 'text/html;charset=utf-8', 'set-cookie': SET_COOKIE})
            h.route(r'^https://www\.rfc-editor\.org/about/contact/$', text='<html><body>Contact</body></html>',
                    headers={'content-type': 'text/html;charset=utf-8', 'set-cookie': 'lang=fr; Path=/'})
            h.route(r'^https://www\.rfc-editor\.org/', text='<html><body>page</body></html>', headers=HTML)

            h.run('LINKED_URL_INTERNAL', RFC_PAGE)

            fetched = h.urls()
            self.assertEqual('https://www.rfc-editor.org/robots.txt', fetched[0])
            self.assertEqual(RFC_PAGE, fetched[1])
            # Disallowed paths are reported as links but not fetched
            self.assertIn('https://www.rfc-editor.org/rfc/rerendered/rfc9309.html', h.data('LINKED_URL_INTERNAL'))
            self.assertNotIn('https://www.rfc-editor.org/rfc/rerendered/rfc9309.html', fetched)
            self.assertNotIn('https://www.rfc-editor.org/rfc/authors/', fetched)
            for allowed in ['https://www.rfc-editor.org/', 'https://www.rfc-editor.org/about/contact/',
                            'https://www.rfc-editor.org/authors/rfc-style-guide/',
                            'https://www.rfc-editor.org/info/rfc9110']:
                self.assertIn(allowed, fetched)
            self.assertEqual(['https://datatracker.ietf.org/doc/rfc9309/'], h.data('LINKED_URL_EXTERNAL'))

            # Cookies the site set come back as a name/value dict on later requests of the same site
            by_url = {r['url']: r for r in h.requests}
            self.assertIsNone(by_url[RFC_PAGE]['cookies'])
            self.assertEqual({'__cf_bm': 'placeholder-token-1', 'lang': 'en'},
                             by_url['https://www.rfc-editor.org/about/contact/']['cookies'])
            self.assertEqual({'__cf_bm': 'placeholder-token-1', 'lang': 'fr'},
                             h.module.siteCookies['www.rfc-editor.org'])

    def test_handleEvent_cookies_can_be_disabled(self):
        with self.harness(target='rfc-editor.org', usecookies=False) as h:
            h.route(r'^https://www\.rfc-editor\.org/info/rfc9309/$', text=fixture_text('sfp_spider/rfc_editor_page.html'),
                    headers={'content-type': 'text/html;charset=utf-8', 'set-cookie': SET_COOKIE})
            h.route(r'^https://www\.rfc-editor\.org/', text='<html><body>page</body></html>', headers=HTML)

            h.run('LINKED_URL_INTERNAL', RFC_PAGE)

            # The page set cookies and its same-site links were fetched after it, none with them.
            self.assertEqual([RFC_PAGE, 'https://www.rfc-editor.org/', 'https://www.rfc-editor.org/about/rfc-editor/',
                              'https://www.rfc-editor.org/about/contact/', 'https://www.rfc-editor.org/authors/rfc-style-guide/',
                              'https://www.rfc-editor.org/info/rfc2119', 'https://www.rfc-editor.org/info/rfc9110',
                              'https://www.rfc-editor.org/rfc/rerendered/rfc9309.html', 'https://www.rfc-editor.org/rfc/authors/'],
                             h.urls())
            self.assertEqual([None] * 9, [r['cookies'] for r in h.requests])
            self.assertEqual({}, h.module.siteCookies)

    def test_handleEvent_cookie_values_are_never_logged(self):
        # fetchUrl reports header names lower-cased, so the module reads "set-cookie"; what it logs
        # about the jar is the cookie names, as sflib does for the cookies it sends.
        with self.harness(target='rfc-editor.org') as h, mock.patch.object(h.module, 'debug') as debug:
            h.route(r'^https://www\.rfc-editor\.org/info/rfc9309/$', text=fixture_text('sfp_spider/rfc_editor_page.html'),
                    headers={'content-type': 'text/html;charset=utf-8', 'set-cookie': SET_COOKIE})
            h.route(r'^https://www\.rfc-editor\.org/', text='<html><body>page</body></html>', headers=HTML)

            h.run('LINKED_URL_INTERNAL', RFC_PAGE)

            logged = [str(c.args[0]) for c in debug.call_args_list]
            self.assertIn('Saving cookies for www.rfc-editor.org: __cf_bm, lang', logged)
            self.assertIn('Restoring cookies for www.rfc-editor.org: __cf_bm, lang', logged)
            self.assertFalse([line for line in logged if 'placeholder-token-1' in line])

    def test_parseSetCookie_handles_folded_headers_and_expiry_dates(self):
        self.assertEqual({'__cf_bm': 'placeholder-token-1', 'lang': 'en'}, sfp_spider.parseSetCookie(SET_COOKIE))
        self.assertEqual({'sid': 'a=b'}, sfp_spider.parseSetCookie('sid=a=b; Expires=Wed, 21-Oct-2026 07:28:00 GMT'))
        self.assertEqual({}, sfp_spider.parseSetCookie(''))
        self.assertEqual({}, sfp_spider.parseSetCookie(None))
        self.assertEqual({}, sfp_spider.parseSetCookie('HttpOnly; Secure'))

    def test_robotsDisallowed_matches_path_prefixes(self):
        with self.harness(target='rfc-editor.org') as h:
            h.module.robotsRules['https://www.rfc-editor.org'] = ['/rfc/authors/', '/*.pdf$', '/search']
            blocked = h.module.robotsDisallowed
            self.assertTrue(blocked('https://www.rfc-editor.org/rfc/authors/index.html'))
            self.assertTrue(blocked('https://www.rfc-editor.org/rfc/rfc9309.pdf'))
            self.assertTrue(blocked('https://www.rfc-editor.org/search?q=robots'))
            # A rule is a prefix of the path, not a substring of the URL
            self.assertFalse(blocked('https://www.rfc-editor.org/about/rfc/authors/'))
            self.assertFalse(blocked('https://www.rfc-editor.org/blog/search-tips'))
            self.assertFalse(blocked('https://www.rfc-editor.org/rfc/rfc9309.pdf.html'))
            # Rules only apply to their own site
            self.assertFalse(blocked('https://rfc-editor.org/rfc/authors/'))

            h.module.robotsRules['https://www.iana.org'] = ['/']
            self.assertTrue(blocked('https://www.iana.org/anything'))

    ROBOTS_WITH_GROUPS = ("User-agent: *\n"
                          "Disallow: /rfc/authors/\n"
                          "\n"
                          "User-agent: ExampleCrawler\n"
                          "Disallow: /info/rfc9110\n"
                          "\n"
                          "User-agent: GPTBot\n"
                          "Disallow: /\n")

    def robots_run(self, **opts):
        h = self.harness(target='rfc-editor.org', robotsonly=True, **opts)
        h.route(r'^https://www\.rfc-editor\.org/robots\.txt$', text=self.ROBOTS_WITH_GROUPS,
                headers={'content-type': 'text/plain'})
        h.route(r'^https://www\.rfc-editor\.org/info/rfc9309/$', text=fixture_text('sfp_spider/rfc_editor_page.html'),
                headers={'content-type': 'text/html;charset=utf-8'})
        h.route(r'^https://www\.rfc-editor\.org/', text='<html><body>page</body></html>', headers=HTML)
        with h:
            h.run('LINKED_URL_INTERNAL', RFC_PAGE)
        return h

    def test_handleEvent_robots_group_for_our_user_agent_wins(self):
        # The product token of the User-Agent sfp_spider sends picks its group, which replaces "*"
        h = self.robots_run(_useragent='ExampleCrawler/2.0 (+https://example.org/bot)')
        self.assertEqual(['/info/rfc9110'], h.module.robotsRules['https://www.rfc-editor.org'])
        self.assertNotIn('https://www.rfc-editor.org/info/rfc9110', h.urls())
        self.assertIn('https://www.rfc-editor.org/rfc/authors/', h.urls())
        self.assertIn('https://www.rfc-editor.org/info/rfc9110', h.data('LINKED_URL_INTERNAL'))

    def test_handleEvent_robots_star_group_applies_to_other_user_agents(self):
        from spiderfoot.config import DEFAULT_USER_AGENT
        h = self.robots_run(_useragent=DEFAULT_USER_AGENT)
        self.assertEqual(['/rfc/authors/'], h.module.robotsRules['https://www.rfc-editor.org'])
        self.assertNotIn('https://www.rfc-editor.org/rfc/authors/', h.urls())
        self.assertIn('https://www.rfc-editor.org/info/rfc9110', h.urls())

    def test_handleEvent_empty_disallow_blocks_nothing(self):
        with self.harness(robotsonly=True) as h:
            h.route(r'^https://www\.iana\.org/robots\.txt$', text=fixture_text('sfp_spider/iana_robots.txt'))
            self.iana_routes(h)

            h.run('INTERNET_NAME', 'www.iana.org')

            self.assertEqual([], h.module.robotsRules['https://www.iana.org'])
            self.assertIn('https://www.iana.org/about', h.urls())

    def test_handleEvent_unreachable_host_emits_nothing(self):
        with self.harness(start=['http://', 'https://']) as h:
            self.assertEqual([], h.run('INTERNET_NAME', 'www.iana.org'))
            self.assertEqual(['http://www.iana.org', 'https://www.iana.org'], h.urls())

    def test_handleEvent_image_content_is_not_stored(self):
        with self.harness(maxlevels=0) as h:
            h.route(r'^https://www\.iana\.org/logo$', text='\x89PNG', headers={'content-type': 'image/png'})

            h.run('LINKED_URL_INTERNAL', 'https://www.iana.org/logo')

            self.assertEqual(['image/png'], h.data('TARGET_WEB_CONTENT_TYPE'))
            self.assertEqual(['200'], h.data('HTTP_CODE'))
            self.assertEqual([], h.data('TARGET_WEB_CONTENT'))

    def test_handleEvent_ignores_own_events_and_duplicates(self):
        with self.harness() as h:
            self.iana_routes(h)
            own = h.event('LINKED_URL_INTERNAL', 'https://www.iana.org/about', module='sfp_spider')
            h.module.handleEvent(own)
            self.assertEqual([], h.requests)

            h.run('LINKED_URL_INTERNAL', 'https://www.iana.org/about')
            fetched = ['https://www.iana.org/about', 'https://www.iana.org/', 'https://www.iana.org/domains',
                       'https://www.iana.org/protocols', 'https://www.iana.org/numbers',
                       'https://www.iana.org/static/img/iana-logo-header.426b3ac01d35.svg']
            self.assertEqual(fetched, h.urls())
            # The same link again fetches nothing more.
            h.run('LINKED_URL_INTERNAL', 'https://www.iana.org/about')
            self.assertEqual(fetched, h.urls())
