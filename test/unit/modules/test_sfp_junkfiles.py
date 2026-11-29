# Fixtures (test/unit/modules/fixtures/sfp_junkfiles/):
#   head_responses.json - status codes and headers of HEAD requests made with
#   curl on 2026-11-29: found_200 is https://www.python.org/robots.txt,
#   missing_404 is https://www.example.com/index.php.bak; forbidden_403 is the
#   answer wordpress.org gives for /news/.htaccess.
import unittest

from modules.sfp_junkfiles import sfp_junkfiles
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, response


def _head(kind, realurl=None):
    r = fixture_json('sfp_junkfiles/head_responses.json')[kind]
    return response(code=r['code'], headers=r['headers'], realurl=realurl)


class TestModuleJunkfiles(unittest.TestCase):

    def test_opts(self):
        module = sfp_junkfiles()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_junkfiles()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_junkfiles()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_junkfiles()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_finds_backup_junk_and_archived_directory(self):
        with ModuleHarness(sfp_junkfiles, self.default_options, opts=self.default_options) as h:
            h.route(r'/blog/index\.php\.bak$', _head('found_200'), method='HEAD')
            h.route(r'/blog/\.DS_Store$', _head('found_200'), method='HEAD')
            h.route(r'/blog\.zip$', _head('found_200'), method='HEAD')
            h.route(r'/blog/\.htaccess$', _head('forbidden_403'), method='HEAD')
            h.route(r'spiderfoot\.net/', _head('missing_404'), method='HEAD')

            events = h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/blog/index.php?id=1#comments')

            self.assertEqual(['JUNK_FILE', 'JUNK_FILE', 'JUNK_FILE'], [e.eventType for e in events])
            self.assertEqual([
                'https://spiderfoot.net/blog/index.php.bak',
                'https://spiderfoot.net/blog/.DS_Store',
                'https://spiderfoot.net/blog.zip',
            ], h.data('JUNK_FILE'))
            self.assertEqual([], h.unmatched)
            self.assertEqual({'HEAD'}, {r['method'] for r in h.requests})
            # Candidates come from the URL without its query string or fragment
            self.assertFalse([u for u in h.urls() if '?' in u or '#' in u])
            self.assertIn('https://spiderfoot.net/blog/index.php.tmp', h.urls())
            # each hit is confirmed against a random sibling that must 404
            self.assertTrue([u for u in h.urls() if u.startswith('https://spiderfoot.net/blog/index.php.bak') and u != 'https://spiderfoot.net/blog/index.php.bak'])

    def test_handleEvent_slashes_in_query_string_are_not_directories(self):
        with ModuleHarness(sfp_junkfiles, self.default_options, opts=self.default_options) as h:
            h.route(r'spiderfoot\.net/', _head('missing_404'), method='HEAD')

            h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/blog/index.php?id=1/2/3')

            self.assertIn('https://spiderfoot.net/blog/.htaccess', h.urls())
            self.assertIn('https://spiderfoot.net/blog.zip', h.urls())
            self.assertFalse([u for u in h.urls() if '?' in u or 'id=1' in u])

    def test_handleEvent_host_without_404s_is_skipped(self):
        with ModuleHarness(sfp_junkfiles, self.default_options, opts=self.default_options) as h:
            h.route(r'spiderfoot\.net/', _head('found_200'), method='HEAD')

            self.assertEqual([], h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/index.php'))
            requests = len(h.requests)
            self.assertEqual(2, requests)  # index.php.tmp and its validity check

            self.assertEqual([], h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/other/page.php'))
            self.assertEqual(requests, len(h.requests))

    def test_handleEvent_redirected_or_missing_candidates_are_not_junk(self):
        with ModuleHarness(sfp_junkfiles, self.default_options, opts=self.default_options) as h:
            h.route(r'\.bak$', _head('found_200', realurl='https://spiderfoot.net/login'), method='HEAD')
            h.route(r'spiderfoot\.net/', _head('missing_404'), method='HEAD')

            self.assertEqual([], h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/shop/cart.asp'))
            self.assertEqual([], h.emitted())

    def test_handleEvent_unreachable_host_emits_nothing(self):
        with ModuleHarness(sfp_junkfiles, self.default_options, opts=self.default_options) as h:
            self.assertEqual([], h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/docs/guide.html'))
            self.assertTrue(h.unmatched)
