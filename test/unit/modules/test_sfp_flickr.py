# Fixtures (no API key was available, so these follow the official documentation):
#   fixtures/sfp_flickr/photos_search.json: the example response of
#       https://www.flickr.com/services/api/flickr.photos.search.html (photo ids 2636, 2635, 2633, 2610,
#       page/pages/perpage/total) rendered as JSON per https://www.flickr.com/services/api/response.json.html,
#       with the description/ownername/path_alias extras filled in with sample text. Written 2026-11-29.
#   fixtures/sfp_flickr/invalid_key.json: real response of
#       https://www.flickr.com/services/rest/?method=flickr.photos.search&text=spiderfoot&format=json&nojsoncallback=1
#       (no api_key) captured 2026-11-29.
import unittest

from modules.sfp_flickr import sfp_flickr
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, response

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', '// ===END ICANN DOMAINS===']
REST = r'www\.flickr\.com/services/rest/\?'


class TestModuleFlickr(unittest.TestCase):

    def test_opts(self):
        module = sfp_flickr()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_flickr()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_flickr()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_flickr()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        base = {**self.default_options, '_internettlds': TLDS, 'api_key': 'k', 'pause': 0}
        return ModuleHarness(sfp_flickr, self.default_options, opts={**base, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_photo_text_yields_emails_links_and_hosts(self):
        with self.harness() as h:
            h.route(REST, json=fixture_json('sfp_flickr/photos_search.json'))
            h.dns_answer('A', 'www.spiderfoot.net', ['1.2.3.4'])
            h.run('DOMAIN_NAME', 'spiderfoot.net')

            self.assertEqual(1, len(h.requests))
            url = h.urls()[0]
            self.assertTrue(url.startswith('https://www.flickr.com/services/rest/?method=flickr.photos.search&api_key=k&text=spiderfoot.net'))
            self.assertIn('nojsoncallback=1', url)
            self.assertIn('extras=description%2Cowner_name%2Cpath_alias', url)

            self.assertEqual(['photos@spiderfoot.net'], h.data('EMAILADDR'))
            self.assertEqual(['admin@spiderfoot.net'], h.data('EMAILADDR_GENERIC'))
            self.assertEqual(['https://www.spiderfoot.net/gallery/launch', 'https://docs.spiderfoot.net/install/'],
                             h.data('LINKED_URL_INTERNAL'))
            self.assertEqual(['www.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual(['docs.spiderfoot.net'], h.data('INTERNET_NAME_UNRESOLVED'))
            self.assertEqual([], h.data('DOMAIN_NAME'))
            # Nothing from the unrelated example.com photo
            self.assertFalse([e for e in h.emitted() if 'example.com' in e.data])

    def test_handleEvent_follows_pages(self):
        page1 = fixture_json('sfp_flickr/photos_search.json')
        page1['photos']['pages'] = 2
        page2 = {'photos': {'page': 2, 'pages': 2, 'perpage': 100, 'total': 5, 'photo': [
            {'id': '1', 'title': 'x', 'description': {'_content': 'https://shop.spiderfoot.net/prints/'}}]}, 'stat': 'ok'}

        def answer(url, kwargs):
            return response(json_body=page2 if '&page=2&' in url else page1)

        with self.harness(dns_resolve=False) as h:
            h.route(REST, answer)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(2, len(h.requests))
            self.assertIn('https://shop.spiderfoot.net/prints/', h.data('LINKED_URL_INTERNAL'))
            self.assertEqual(['docs.spiderfoot.net', 'shop.spiderfoot.net', 'www.spiderfoot.net'], sorted(h.data('INTERNET_NAME')))

    def test_handleEvent_max_allowed_pages_caps_pagination(self):
        page = fixture_json('sfp_flickr/photos_search.json')
        page['photos'].update({'pages': 50, 'max_allowed_pages': 2})
        with self.harness(dns_resolve=False) as h:
            h.route(REST, json=page)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(2, len(h.requests))
            self.assertIn('&page=2&', h.urls()[1])

    def test_handleEvent_maxpages_option_caps_pagination(self):
        page = fixture_json('sfp_flickr/photos_search.json')
        page['photos']['pages'] = 50
        with self.harness(dns_resolve=False, maxpages=3) as h:
            h.route(REST, json=page)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(3, len(h.requests))
            # Results already reported on page 1 are not repeated
            self.assertEqual(['photos@spiderfoot.net'], h.data('EMAILADDR'))

    def test_handleEvent_no_api_key_sets_errorState_without_requests(self):
        with self.harness(api_key='') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertEqual([], h.requests)
            self.assertTrue(h.module.errorState)

    def test_handleEvent_invalid_key_sets_errorState(self):
        with self.harness() as h:
            h.route(REST, json=fixture_json('sfp_flickr/invalid_key.json'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            h.run('DOMAIN_NAME', 'spiderfoot.org')
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_http_error_emits_nothing(self):
        with self.harness() as h:
            h.route(REST, text='<html>Service Unavailable</html>', code=503)
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))

    def test_handleEvent_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(REST, text='jsonFlickrApi({"stat":"ok"')
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_no_photos_emits_nothing(self):
        with self.harness() as h:
            h.route(REST, json={'photos': {'page': 1, 'pages': 0, 'perpage': 100, 'total': 0, 'photo': []}, 'stat': 'ok'})
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))

    def test_handleEvent_ignores_own_events(self):
        with self.harness() as h:
            h.module.handleEvent(h.event('DOMAIN_NAME', 'docs.spiderfoot.net', module='sfp_flickr'))
            self.assertEqual([], h.requests)
            self.assertEqual([], h.emitted())
