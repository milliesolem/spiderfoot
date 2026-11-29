# Fixtures (sfp_googleobjectstorage/), anonymous XML API GETs captured 2026-11-29:
#   list_open.xml      - https://gcp-public-data-landsat.storage.googleapis.com (200
#                        ListBucketResult, Google public dataset), trimmed to three <Contents>.
#   access_denied.xml  - https://test.storage.googleapis.com (403 AccessDenied, private bucket).
#   no_such_bucket.xml - https://spiderfoot.storage.googleapis.com (404 NoSuchBucket).
import unittest

from modules.sfp_googleobjectstorage import sfp_googleobjectstorage
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', '// ===END ICANN DOMAINS===']


def xml(name, code):
    return {'text': fixture_text(f'sfp_googleobjectstorage/{name}.xml'), 'code': code}


class TestModuleGoogleobjectstorage(unittest.TestCase):

    def test_opts(self):
        module = sfp_googleobjectstorage()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_googleobjectstorage()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_googleobjectstorage()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_googleobjectstorage()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_googleobjectstorage, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_domain_should_report_open_and_private_buckets(self):
        with self.harness(suffixes='-assets,-backup') as h:
            h.route(r'^https://spiderfoot-assets\.storage\.googleapis\.com$', **xml('list_open', 200))
            h.route(r'^https://spiderfoot-backup\.storage\.googleapis\.com$', **xml('access_denied', 403))
            h.route(r'storage\.googleapis\.com', **xml('no_such_bucket', 404))

            h.run('DOMAIN_NAME', 'spiderfoot.net')

            self.assertEqual(sorted(f'https://{n}.storage.googleapis.com' for n in [
                'spiderfootnet', 'spiderfootnet-assets', 'spiderfootnet-backup',
                'spiderfoot', 'spiderfoot-assets', 'spiderfoot-backup']), sorted(h.urls()))
            self.assertEqual(['https://spiderfoot-assets.storage.googleapis.com',
                              'https://spiderfoot-backup.storage.googleapis.com'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual(['spiderfoot-assets.storage.googleapis.com: 3 files found.'],
                             h.data('CLOUD_STORAGE_BUCKET_OPEN'))
            opened = h.emitted('CLOUD_STORAGE_BUCKET_OPEN')[0]
            self.assertEqual('https://spiderfoot-assets.storage.googleapis.com', opened.sourceEvent.data)
            self.assertEqual([], h.unmatched)

    def test_handleEvent_every_candidate_is_checked_including_the_last_partial_batch(self):
        with self.harness(_maxthreads=20) as h:
            h.route(r'storage\.googleapis\.com', **xml('no_such_bucket', 404))
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertEqual(66, len(set(h.urls())))
            self.assertIn('https://spiderfoot-development.storage.googleapis.com', h.urls())

    def test_handleEvent_reserved_names_are_not_tried(self):
        with self.harness(suffixes='dev') as h:
            h.run('DOMAIN_NAME', 'google.com')
            self.assertEqual([], h.requests)

    def test_handleEvent_no_such_bucket_or_network_failure_should_emit_nothing(self):
        with self.harness(suffixes='dev') as h:
            h.route(r'^https://spiderfoot\.storage', **xml('no_such_bucket', 404))
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertEqual(4, len(h.requests))

    def test_handleEvent_linked_virtual_hosted_url_should_list_bucket(self):
        with self.harness() as h:
            h.route(r'^https://spiderfoot-assets\.storage\.googleapis\.com$', **xml('list_open', 200))
            link = h.event('LINKED_URL_EXTERNAL', 'https://spiderfoot-assets.storage.googleapis.com/img/logo.png')
            h.module.handleEvent(link)
            self.assertEqual(['spiderfoot-assets.storage.googleapis.com'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual(['spiderfoot-assets.storage.googleapis.com: 3 files found.'],
                             h.data('CLOUD_STORAGE_BUCKET_OPEN'))
            bucket = h.emitted('CLOUD_STORAGE_BUCKET')[0]
            self.assertIs(link, bucket.sourceEvent)
            self.assertIs(bucket, h.emitted('CLOUD_STORAGE_BUCKET_OPEN')[0].sourceEvent)

    def test_handleEvent_linked_path_style_url_should_be_recognised(self):
        with self.harness() as h:
            h.route(r'^https://storage\.googleapis\.com/spiderfoot-assets$', **xml('access_denied', 403))
            h.run('LINKED_URL_EXTERNAL', 'https://storage.googleapis.com/spiderfoot-assets/js/app.js')
            h.run('LINKED_URL_EXTERNAL', 'https://storage.cloud.google.com/spiderfoot-assets/doc.pdf')
            self.assertEqual(['storage.googleapis.com/spiderfoot-assets', 'storage.cloud.google.com/spiderfoot-assets'],
                             h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual([], h.data('CLOUD_STORAGE_BUCKET_OPEN'))
            self.assertEqual(['https://storage.googleapis.com/spiderfoot-assets'] * 2, h.urls())

    def test_handleEvent_linked_dotted_bucket_should_be_listed_path_style(self):
        # *.storage.googleapis.com certificates cannot cover www.spiderfoot.net.storage.googleapis.com.
        with self.harness() as h:
            h.route(r'^https://storage\.googleapis\.com/www\.spiderfoot\.net$', **xml('list_open', 200))
            h.run('LINKED_URL_EXTERNAL', 'https://www.spiderfoot.net.storage.googleapis.com/index.html')
            self.assertEqual(['www.spiderfoot.net.storage.googleapis.com'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual(['www.spiderfoot.net.storage.googleapis.com: 3 files found.'],
                             h.data('CLOUD_STORAGE_BUCKET_OPEN'))
            self.assertEqual(['https://storage.googleapis.com/www.spiderfoot.net'], h.urls())

    def test_handleEvent_linked_json_api_and_other_hosts_should_be_ignored(self):
        with self.harness() as h:
            for url in ['https://storage.googleapis.com/download/storage/v1/b/x/o/y',
                        'https://storage.googleapis.com/',
                        'https://www.googleapis.com/storage/v1/b/x']:
                self.assertEqual([], h.run('LINKED_URL_EXTERNAL', url))
            self.assertEqual([], h.requests)
