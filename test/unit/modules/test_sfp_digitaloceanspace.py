# Fixtures (sfp_digitaloceanspace/), anonymous GETs of space roots captured 2026-11-29:
#   list_open.xml      - https://wordpress.nyc3.digitaloceanspaces.com (200 ListBucketResult
#                        with two keys, an open space found while probing common names).
#   access_denied.xml  - https://digitalocean.sfo3.digitaloceanspaces.com (403 AccessDenied).
#   no_such_bucket.xml - https://zzqxnonexist8812abc.nyc3.digitaloceanspaces.com (404 NoSuchBucket).
import unittest

from modules.sfp_digitaloceanspace import sfp_digitaloceanspace
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', '// ===END ICANN DOMAINS===']


def xml(name, code):
    return {'text': fixture_text(f'sfp_digitaloceanspace/{name}.xml'), 'code': code}


class TestModuleDigitaloceanspace(unittest.TestCase):

    def test_opts(self):
        module = sfp_digitaloceanspace()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_digitaloceanspace()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_digitaloceanspace()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_digitaloceanspace()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_digitaloceanspace, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_default_endpoints_cover_every_spaces_region(self):
        regions = {e.split('.')[0] for e in sfp_digitaloceanspace.opts['endpoints'].split(',')}
        self.assertEqual({'nyc3', 'ams3', 'sfo2', 'sfo3', 'sgp1', 'lon1', 'fra1', 'tor1',
                          'blr1', 'syd1', 'atl1', 'ric1', 'mkc1'}, regions)

    def test_handleEvent_domain_should_report_open_and_private_spaces(self):
        with self.harness(endpoints='nyc3.digitaloceanspaces.com,sfo3.digitaloceanspaces.com', suffixes='-media') as h:
            h.route(r'^https://spiderfoot-media\.nyc3\.digitaloceanspaces\.com$', **xml('list_open', 200))
            h.route(r'^https://spiderfoot\.sfo3\.digitaloceanspaces\.com$', **xml('access_denied', 403))
            h.route(r'digitaloceanspaces\.com', **xml('no_such_bucket', 404))

            h.run('DOMAIN_NAME', 'spiderfoot.net')

            self.assertEqual(8, len(set(h.urls())))
            self.assertEqual(['https://spiderfoot.sfo3.digitaloceanspaces.com',
                              'https://spiderfoot-media.nyc3.digitaloceanspaces.com'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual(['https://spiderfoot-media.nyc3.digitaloceanspaces.com: 2 files found.'],
                             h.data('CLOUD_STORAGE_BUCKET_OPEN'))
            opened = h.emitted('CLOUD_STORAGE_BUCKET_OPEN')[0]
            self.assertEqual('https://spiderfoot-media.nyc3.digitaloceanspaces.com', opened.sourceEvent.data)
            self.assertEqual([], h.unmatched)

    def test_handleEvent_every_candidate_is_checked_including_the_last_partial_batch(self):
        with self.harness(endpoints='nyc3.digitaloceanspaces.com', _maxthreads=20) as h:
            h.route(r'digitaloceanspaces\.com', **xml('no_such_bucket', 404))
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertEqual(66, len(set(h.urls())))
            self.assertIn('https://spiderfoot-development.nyc3.digitaloceanspaces.com', h.urls())

    def test_handleEvent_no_such_space_should_emit_nothing(self):
        with self.harness(endpoints='nyc3.digitaloceanspaces.com', suffixes='dev') as h:
            h.route(r'digitaloceanspaces\.com', **xml('no_such_bucket', 404))
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))

    def test_handleEvent_linked_cdn_url_should_list_through_origin(self):
        with self.harness() as h:
            h.route(r'^https://spiderfoot\.fra1\.digitaloceanspaces\.com$', **xml('list_open', 200))
            link = h.event('LINKED_URL_EXTERNAL', 'https://spiderfoot.fra1.cdn.digitaloceanspaces.com/img/logo.png')
            h.module.handleEvent(link)
            self.assertEqual(['spiderfoot.fra1.cdn.digitaloceanspaces.com'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual(['spiderfoot.fra1.cdn.digitaloceanspaces.com: 2 files found.'],
                             h.data('CLOUD_STORAGE_BUCKET_OPEN'))
            bucket = h.emitted('CLOUD_STORAGE_BUCKET')[0]
            self.assertIs(link, bucket.sourceEvent)
            self.assertIs(bucket, h.emitted('CLOUD_STORAGE_BUCKET_OPEN')[0].sourceEvent)

    def test_handleEvent_linked_path_style_url_should_report_space_path(self):
        with self.harness() as h:
            h.route(r'^https://ams3\.digitaloceanspaces\.com/spiderfoot$', **xml('access_denied', 403))
            h.run('LINKED_URL_EXTERNAL', 'https://ams3.digitaloceanspaces.com/spiderfoot/file.zip')
            self.assertEqual(['ams3.digitaloceanspaces.com/spiderfoot'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual([], h.data('CLOUD_STORAGE_BUCKET_OPEN'))

    def test_handleEvent_linked_region_root_should_be_ignored(self):
        with self.harness() as h:
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://nyc3.digitaloceanspaces.com/'))
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://www.digitalocean.com/products/spaces'))
            self.assertEqual([], h.requests)
