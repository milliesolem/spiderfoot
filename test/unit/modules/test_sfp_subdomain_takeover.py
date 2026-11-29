# Fixtures (sfp_subdomain_takeover/), captured 2026-11-29:
#   fingerprints.json     - six entries (github, s3 bucket, surge, azure-trafficmanager,
#                           azure-appservice, worksites.net) of the 43 in
#                           https://raw.githubusercontent.com/haccer/subjack/master/subjack/fingerprints.json,
#                           unchanged. The old master/fingerprints.json URL now answers 404.
#   github_pages_404.html - https://zzqxnonexist8812abc.github.io/ (404), styles and images removed.
import unittest

from modules.sfp_subdomain_takeover import sfp_subdomain_takeover
from test.unit.modules.harness import ModuleHarness, fixture_text

FINGERPRINTS = r'^https://raw\.githubusercontent\.com/haccer/subjack/master/subjack/fingerprints\.json$'


class TestModuleSubdomain_takeover(unittest.TestCase):

    def test_opts(self):
        module = sfp_subdomain_takeover()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        with self.harness() as h:
            self.assertFalse(h.module.errorState)

    def test_watchedEvents_should_return_list(self):
        module = sfp_subdomain_takeover()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_subdomain_takeover()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, text=None, code=200, cached=None):
        """Harness whose module has been set up against a routed fingerprint list.

        setup() fetches the list, so the route and the cache are in place
        before the harness sets the module up.
        """
        fingerprints = fixture_text('sfp_subdomain_takeover/fingerprints.json') if text is None else text
        return ModuleHarness(sfp_subdomain_takeover, self.default_options, opts=self.default_options,
                             target_value='spiderfoot.net', target_type='INTERNET_NAME',
                             routes=[{'pattern': FINGERPRINTS, 'text': fingerprints, 'code': code}],
                             cache=None if cached is None else {'subjack-fingerprints-v2': cached})

    def test_setup_should_load_and_cache_the_subjack_list(self):
        with self.harness() as h:
            self.assertEqual(['https://raw.githubusercontent.com/haccer/subjack/master/subjack/fingerprints.json'], h.urls())
            self.assertEqual(6, len(h.module.fingerprints))
            self.assertIn('subjack-fingerprints-v2', h.cache)

    def test_setup_should_use_the_cached_list(self):
        with self.harness(cached='[{"service": "github", "cname": ["github.io"], "fingerprint": ["x"], "nxdomain": false}]') as h:
            self.assertEqual([], h.requests)
            self.assertEqual(['github'], [f['service'] for f in h.module.fingerprints])

    def test_setup_missing_list_should_set_errorState(self):
        with self.harness(text='404: Not Found', code=404) as h:
            self.assertTrue(h.module.errorState)
            self.assertNotIn('subjack-fingerprints-v2', h.cache)
            self.assertEqual([], h.run('AFFILIATE_INTERNET_NAME_UNRESOLVED', 'spiderfoot.trafficmanager.net'))

    def test_setup_malformed_list_should_set_errorState(self):
        for body in ['<html>rate limited</html>', '{"service": "github"}']:
            with self.harness(text=body) as h:
                self.assertTrue(h.module.errorState, body)
                self.assertNotIn('subjack-fingerprints-v2', h.cache)

    def test_handleEvent_unclaimed_github_pages_should_be_hijackable(self):
        with self.harness() as h:
            h.route(r'^https://spiderfoot-docs\.github\.io/$', code=404,
                    text=fixture_text('sfp_subdomain_takeover/github_pages_404.html'))
            h.requests.clear()
            h.run('AFFILIATE_INTERNET_NAME', 'spiderfoot-docs.github.io')
            self.assertEqual(['spiderfoot-docs.github.io'], h.data('AFFILIATE_INTERNET_NAME_HIJACKABLE'))
            # Matched over HTTPS, so plain HTTP is never tried.
            self.assertEqual(['https://spiderfoot-docs.github.io/'], h.urls())

    def test_handleEvent_fingerprint_over_http_only_should_be_reported_once(self):
        with self.harness() as h:
            h.route(r'^http://spiderfoot-assets\.s3\.amazonaws\.com/$', code=404,
                    text='<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>')
            h.requests.clear()
            h.run('AFFILIATE_INTERNET_NAME', 'spiderfoot-assets.s3.amazonaws.com')
            self.assertEqual(['spiderfoot-assets.s3.amazonaws.com'], h.data('AFFILIATE_INTERNET_NAME_HIJACKABLE'))
            self.assertEqual(['https://spiderfoot-assets.s3.amazonaws.com/', 'http://spiderfoot-assets.s3.amazonaws.com/'],
                             h.urls())

    def test_handleEvent_claimed_site_should_not_be_hijackable(self):
        with self.harness() as h:
            h.route(r'github\.io/$', text='<html><title>SpiderFoot docs</title></html>')
            h.requests.clear()
            self.assertEqual([], h.run('AFFILIATE_INTERNET_NAME', 'spiderfoot-docs.github.io'))
            self.assertEqual(['https://spiderfoot-docs.github.io/', 'http://spiderfoot-docs.github.io/'], h.urls())

    def test_handleEvent_unknown_service_should_not_be_fetched(self):
        # worksites.net has an empty CNAME pattern in subjack, which must not match every host.
        with self.harness() as h:
            h.requests.clear()
            self.assertEqual([], h.run('AFFILIATE_INTERNET_NAME', 'www.example.com'))
            self.assertEqual([], h.requests)

    def test_handleEvent_resolving_azure_app_with_error_page_should_be_hijackable(self):
        with self.harness() as h:
            h.route(r'azurewebsites\.net/$', code=404,
                    text='<html><head><title>Microsoft Azure Web App - Error 404</title></head>'
                         '<body><h1>Error 404 - Web app not found.</h1></body></html>')
            h.run('AFFILIATE_INTERNET_NAME', 'spiderfoot.azurewebsites.net')
            self.assertEqual(['spiderfoot.azurewebsites.net'], h.data('AFFILIATE_INTERNET_NAME_HIJACKABLE'))

    def test_handleEvent_unresolved_nxdomain_service_should_be_hijackable(self):
        with self.harness() as h:
            h.requests.clear()
            h.run('AFFILIATE_INTERNET_NAME_UNRESOLVED', 'spiderfoot.trafficmanager.net')
            h.run('AFFILIATE_INTERNET_NAME_UNRESOLVED', 'spiderfoot.trafficmanager.net')
            self.assertEqual(['spiderfoot.trafficmanager.net'], h.data('AFFILIATE_INTERNET_NAME_HIJACKABLE'))
            self.assertEqual([], h.requests)

    def test_handleEvent_unresolved_http_only_service_should_not_be_hijackable(self):
        with self.harness() as h:
            self.assertEqual([], h.run('AFFILIATE_INTERNET_NAME_UNRESOLVED', 'spiderfoot-docs.github.io'))
            self.assertEqual([], h.run('AFFILIATE_INTERNET_NAME_UNRESOLVED', 'www.example.com'))
