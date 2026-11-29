# Fixtures (sfp_s3bucket/), anonymous GETs of bucket roots captured 2026-11-29:
#   list_open.xml          - https://noaa-ghcn-pds.s3.amazonaws.com (200 ListBucketResult,
#                            public NOAA dataset), trimmed to its first three <Contents>.
#   access_denied.xml      - https://test.s3.amazonaws.com (403 AccessDenied, private bucket).
#   no_such_bucket.xml     - https://zzqxnonexist8812abc.s3.amazonaws.com (404 NoSuchBucket).
#   permanent_redirect.xml - https://test.s3.eu-central-1.amazonaws.com (301 PermanentRedirect,
#                            bucket lives in another region).
import unittest

from modules.sfp_s3bucket import sfp_s3bucket
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', '// ===END ICANN DOMAINS===']


def xml(name, code):
    return {'text': fixture_text(f'sfp_s3bucket/{name}.xml'), 'code': code}


class TestModuleS3bucket(unittest.TestCase):

    def test_opts(self):
        module = sfp_s3bucket()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_s3bucket()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_s3bucket()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_s3bucket()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_s3bucket, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_domain_should_report_each_bucket_once(self):
        endpoints = 's3.amazonaws.com,s3-us-west-2.amazonaws.com,s3.eu-central-1.amazonaws.com'
        with self.harness(endpoints=endpoints, suffixes='dev,-backup') as h:
            # A public bucket: listed on the global endpoint, redirected elsewhere.
            h.route(r'^https://spiderfoot\.s3\.amazonaws\.com$', **xml('list_open', 200))
            h.route(r'^https://spiderfoot\.s3', **xml('permanent_redirect', 301))
            # A private bucket: denied where it lives, redirected elsewhere.
            h.route(r'^https://spiderfoot-backup\.s3(\.|-us-west-2\.)amazonaws\.com$', **xml('access_denied', 403))
            h.route(r'^https://spiderfoot-backup\.s3', **xml('permanent_redirect', 301))
            h.route(r'amazonaws\.com', **xml('no_such_bucket', 404))

            h.run('DOMAIN_NAME', 'spiderfoot.net')

            names = ['spiderfootnet', 'spiderfootnetdev', 'spiderfootnet-backup',
                     'spiderfoot', 'spiderfootdev', 'spiderfoot-backup']
            self.assertEqual(sorted(f'https://{n}.{e}' for n in names for e in endpoints.split(',')),
                             sorted(h.urls()))
            self.assertEqual(['https://spiderfoot.s3.amazonaws.com', 'https://spiderfoot-backup.s3.amazonaws.com'],
                             h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual(['spiderfoot.s3.amazonaws.com: 3 files found.'], h.data('CLOUD_STORAGE_BUCKET_OPEN'))
            opened = h.emitted('CLOUD_STORAGE_BUCKET_OPEN')[0]
            self.assertEqual('CLOUD_STORAGE_BUCKET', opened.sourceEvent.eventType)
            self.assertEqual('https://spiderfoot.s3.amazonaws.com', opened.sourceEvent.data)
            self.assertEqual('DOMAIN_NAME', opened.sourceEvent.sourceEvent.eventType)
            self.assertEqual([], h.unmatched)

    def test_handleEvent_every_candidate_is_checked_including_the_last_partial_batch(self):
        with self.harness(endpoints='s3.amazonaws.com', _maxthreads=20) as h:
            h.route(r'amazonaws\.com', **xml('no_such_bucket', 404))
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            # 33 names from "spiderfootnet" and 33 from "spiderfoot": 3 full batches and one of 6.
            self.assertEqual(66, len(h.requests))
            self.assertEqual(66, len(set(h.urls())))
            self.assertIn('https://spiderfoot-development.s3.amazonaws.com', h.urls())

    def test_handleEvent_empty_listable_bucket_is_reported_but_not_open(self):
        empty = ('<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                 '<Name>spiderfoot</Name><Prefix></Prefix><Marker></Marker><MaxKeys>1000</MaxKeys>'
                 '<IsTruncated>false</IsTruncated></ListBucketResult>')
        with self.harness(endpoints='s3.amazonaws.com', suffixes='dev') as h:
            h.route(r'^https://spiderfoot\.s3\.amazonaws\.com$', text=empty)
            h.route(r'amazonaws\.com', **xml('no_such_bucket', 404))
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(['https://spiderfoot.s3.amazonaws.com'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual([], h.data('CLOUD_STORAGE_BUCKET_OPEN'))

    def test_handleEvent_unreachable_endpoints_should_emit_nothing(self):
        with self.harness(endpoints='s3.amazonaws.com', suffixes='dev') as h:
            h.route(r'^https://spiderfoot\.s3\.amazonaws\.com$', code=503, text='')
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertEqual(4, len(h.requests))

    def test_handleEvent_forbidden_without_s3_error_should_not_count_as_bucket(self):
        with self.harness(endpoints='s3.amazonaws.com', suffixes='dev') as h:
            h.route(r'amazonaws\.com', code=403, text='<html>Request blocked</html>')
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))

    def test_handleEvent_linked_virtual_hosted_url_should_list_bucket(self):
        with self.harness() as h:
            h.route(r'^https://spiderfoot\.s3\.amazonaws\.com$', **xml('list_open', 200))
            link = h.event('LINKED_URL_EXTERNAL', 'https://spiderfoot.s3.amazonaws.com/images/logo.png')
            h.module.handleEvent(link)

            self.assertEqual(['spiderfoot.s3.amazonaws.com'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual(['spiderfoot.s3.amazonaws.com: 3 files found.'], h.data('CLOUD_STORAGE_BUCKET_OPEN'))
            # The shape correlations/cloud_bucket_open.yaml matches on.
            bucket = h.emitted('CLOUD_STORAGE_BUCKET')[0]
            self.assertIs(link, bucket.sourceEvent)
            self.assertIs(bucket, h.emitted('CLOUD_STORAGE_BUCKET_OPEN')[0].sourceEvent)
            self.assertEqual(['https://spiderfoot.s3.amazonaws.com'], h.urls())

    def test_handleEvent_linked_path_style_url_should_report_bucket_path(self):
        with self.harness() as h:
            h.route(r'^https://s3\.us-east-2\.amazonaws\.com/spiderfoot-assets$', **xml('access_denied', 403))
            h.run('LINKED_URL_EXTERNAL', 'https://s3.us-east-2.amazonaws.com/spiderfoot-assets/js/app.js')
            self.assertEqual(['s3.us-east-2.amazonaws.com/spiderfoot-assets'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual([], h.data('CLOUD_STORAGE_BUCKET_OPEN'))

    def test_handleEvent_linked_website_endpoint_should_list_through_rest_endpoint(self):
        with self.harness() as h:
            h.route(r'^https://spiderfoot\.s3\.amazonaws\.com$', **xml('list_open', 200))
            h.run('LINKED_URL_EXTERNAL', 'http://spiderfoot.s3-website-us-east-1.amazonaws.com/index.html')
            self.assertEqual(['spiderfoot.s3-website-us-east-1.amazonaws.com'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual(['spiderfoot.s3-website-us-east-1.amazonaws.com: 3 files found.'],
                             h.data('CLOUD_STORAGE_BUCKET_OPEN'))

    def test_handleEvent_linked_dotted_bucket_should_be_listed_without_tls_verification(self):
        # *.s3.amazonaws.com certificates cannot cover www.spiderfoot.net.s3.amazonaws.com.
        with self.harness() as h:
            h.route(r'^https://www\.spiderfoot\.net\.s3\.amazonaws\.com$', **xml('list_open', 200))
            h.route(r'^https://spiderfoot\.s3\.amazonaws\.com$', **xml('list_open', 200))
            h.run('LINKED_URL_EXTERNAL', 'http://www.spiderfoot.net.s3.amazonaws.com/index.html')
            h.run('LINKED_URL_EXTERNAL', 'https://spiderfoot.s3.amazonaws.com/logo.png')
            self.assertEqual(['www.spiderfoot.net.s3.amazonaws.com: 3 files found.',
                              'spiderfoot.s3.amazonaws.com: 3 files found.'], h.data('CLOUD_STORAGE_BUCKET_OPEN'))
            self.assertEqual([False, True], [r['verify'] for r in h.requests])

    def test_handleEvent_linked_bucket_is_reported_once(self):
        with self.harness() as h:
            h.route(r'amazonaws\.com', **xml('access_denied', 403))
            h.run('LINKED_URL_EXTERNAL', 'https://spiderfoot.s3.amazonaws.com/a.png')
            h.run('LINKED_URL_EXTERNAL', 'https://spiderfoot.s3.amazonaws.com/b.png')
            self.assertEqual(['spiderfoot.s3.amazonaws.com'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_linked_non_s3_amazonaws_hosts_should_be_ignored(self):
        with self.harness() as h:
            for url in ['https://ec2-1-2-3-4.compute-1.amazonaws.com/x',
                        'https://my-elb-123.us-east-1.elb.amazonaws.com/',
                        'https://s3.amazonaws.com/']:
                self.assertEqual([], h.run('LINKED_URL_EXTERNAL', url))
            self.assertEqual([], h.requests)
