# Fixtures (sfp_ahmia/), captured 2026-11-29 with a browser User-Agent, scripts and
# stylesheet links removed:
#   home.html              - https://ahmia.fi/ ; its search form carries the hidden field
#                            5dff85=77b164 that searches now need (without it /search/
#                            answers 302 to the front page).
#   search_example_com.html - https://ahmia.fi/search/?q=example.com&5dff85=77b164, trimmed
#                            from 381 results to three (a public-inbox git archive, a blog and
#                            a MetaGer link whose redirect_url carries &amp;). It carries the
#                            next token, 89ddf1=11a0e8.
#   search_no_results.html - https://ahmia.fi/search/?q=spiderfoot.net&5dff85=77b164
#                            ("Sorry, but Ahmia couldn't find results for").
import unittest

from modules.sfp_ahmia import sfp_ahmia
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text, response

GIT = 'http://4uok3hntl7oi7b4uf4rtfwefqeexfzil2w6kgk2jn5z2f764irre7byd.onion/git/xmqq1p9550ic.fsf@gitster.g/T/'
BLOG = 'https://xw226dvxac7jzcpsf4xb64r4epr6o5hgn46dxlqk7gnjptakik6xnzqd.onion/microblog/'
METAGER = ('http://metagerv65pwclop2rsfzg4jwowpavpwd6grhhlvdgsswvo6ii4akgyd.onion/meta/settings?focus=science'
           '&url=http%3A%2F%2Fmetagerv65pwclop2rsfzg4jwowpavpwd6grhhlvdgsswvo6ii4akgyd.onion')
SEARCH = r'^https://ahmia\.fi/search/\?q=example\.com&5dff85=77b164$'


class TestModuleAhmia(unittest.TestCase):

    def test_opts(self):
        module = sfp_ahmia()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_ahmia()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_ahmia()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_ahmia()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_ahmia, self.default_options, opts={**self.default_options, **opts},
                             target_value='example.com', target_type='INTERNET_NAME')

    def test_handleEvent_results_should_be_reported_without_fetching(self):
        with self.harness(fetchlinks=False) as h:
            h.route(r'^https://ahmia\.fi/$', text=fixture_text('sfp_ahmia/home.html'))
            h.route(SEARCH, text=fixture_text('sfp_ahmia/search_example_com.html'))
            h.route(r'^https://ahmia\.fi/search/\?q=jane%40example\.com&89ddf1=11a0e8$',
                    text=fixture_text('sfp_ahmia/search_no_results.html'))

            h.run('DOMAIN_NAME', 'example.com')
            self.assertEqual([GIT, BLOG, METAGER], h.data('DARKNET_MENTION_URL'))
            self.assertEqual([], h.data('DARKNET_MENTION_CONTENT'))

            # The next search reuses the token handed out by the results page.
            self.assertEqual([], h.run('EMAILADDR', 'jane@example.com'))
            self.assertEqual(['https://ahmia.fi/',
                              'https://ahmia.fi/search/?q=example.com&5dff85=77b164',
                              'https://ahmia.fi/search/?q=jane%40example.com&89ddf1=11a0e8'], h.urls())
            self.assertEqual([], h.unmatched)

    def test_handleEvent_fetched_pages_must_mention_the_target(self):
        with self.harness(fetchlinks=True) as h:
            h.route(r'^https://ahmia\.fi/$', text=fixture_text('sfp_ahmia/home.html'))
            h.route(SEARCH, text=fixture_text('sfp_ahmia/search_example_com.html'))
            # Mention close to the start of the page: the snippet must not wrap around.
            h.route(r'4uok3hntl7oi7b4uf4rtfwefqeexfzil2w6kgk2jn5z2f764irre7byd\.onion',
                    text='<pre>From: dev@example.com\nSubject: [RFC PATCH] submodule</pre>')
            h.route(r'xw226dvxac7jzcpsf4xb64r4epr6o5hgn46dxlqk7gnjptakik6xnzqd\.onion',
                    text='<html>microblog without the domain</html>')

            h.run('DOMAIN_NAME', 'example.com')

            self.assertEqual([GIT], h.data('DARKNET_MENTION_URL'))
            self.assertEqual(['...<pre>From: dev@example.com\nSubject: [RFC PATCH] submodule</pre>...'],
                             h.data('DARKNET_MENTION_CONTENT'))
            content = h.emitted('DARKNET_MENTION_CONTENT')[0]
            self.assertEqual('DARKNET_MENTION_URL', content.sourceEvent.eventType)
            # The MetaGer page is unreachable (no Tor here) and is skipped.
            self.assertIn(METAGER, h.unmatched)

    def test_handleEvent_refused_token_should_be_refreshed_once(self):
        home = fixture_text('sfp_ahmia/home.html')
        with self.harness(fetchlinks=False) as h:
            h.module.searchToken = {'0ld0ld': 'expired'}
            h.route(r'^https://ahmia\.fi/search/\?q=example\.com&0ld0ld=expired$',
                    response(content=home, realurl='https://ahmia.fi/'))
            h.route(r'^https://ahmia\.fi/$', text=home)
            h.route(SEARCH, text=fixture_text('sfp_ahmia/search_example_com.html'))
            h.run('DOMAIN_NAME', 'example.com')
            self.assertEqual(3, len(h.data('DARKNET_MENTION_URL')))
            self.assertEqual(3, len(h.requests))

    def test_handleEvent_search_always_refused_should_emit_nothing(self):
        home = fixture_text('sfp_ahmia/home.html')
        with self.harness() as h:
            h.route(r'^https://ahmia\.fi/$', text=home)
            h.route(r'ahmia\.fi/search/', response(content=home, realurl='https://ahmia.fi/'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertEqual(4, len(h.requests))

    def test_handleEvent_no_results_should_emit_nothing(self):
        with self.harness() as h:
            h.route(r'^https://ahmia\.fi/$', text=fixture_text('sfp_ahmia/home.html'))
            h.route(r'ahmia\.fi/search/', text=fixture_text('sfp_ahmia/search_no_results.html'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))

    def test_handleEvent_search_error_page_should_emit_nothing(self):
        with self.harness(fetchlinks=False) as h:
            h.route(r'^https://ahmia\.fi/$', text=fixture_text('sfp_ahmia/home.html'))
            # An error page that still carries a link in the results format.
            h.route(SEARCH, code=503, text='<a href="/search/redirect?redirect_url=http://'
                                           'qubesosfasa4zl44o4tws22di6kepyzfeqv3tg4e3ztknltfxqrymdad.onion/">x</a>')
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_front_page_down_should_not_search(self):
        with self.harness() as h:
            h.route(r'^https://ahmia\.fi/$', code=502, text='Bad Gateway')
            self.assertEqual([], h.run('DOMAIN_NAME', 'example.com'))
            self.assertEqual(['https://ahmia.fi/'], h.urls())

    def test_handleEvent_human_names_skipped_when_disabled(self):
        with self.harness(fullnames=False) as h:
            self.assertEqual([], h.run('HUMAN_NAME', 'John Smith'))
            self.assertEqual([], h.requests)
