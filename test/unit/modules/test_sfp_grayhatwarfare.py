# Fixtures (sfp_grayhatwarfare/):
#   buckets_docs_example.json - the "List/Filter buckets" example response of the official v2
#                               documentation, https://buckets.grayhatwarfare.com/docs/api/v2,
#                               copied 2026-11-29.
#   buckets_spiderfoot.json   - the same documented schema (query/meta.results/buckets[] with
#                               id, bucket, fileCount, type) filled with buckets for the keyword
#                               "spiderfoot"; no API key was available to capture a live answer.
# Without a key the endpoint answers 401 {"error": "You don't have access to API. ..."}
# (probed 2026-11-29 on /api/v1/buckets and /api/v2/buckets).
import json

import unittest

from modules.sfp_grayhatwarfare import sfp_grayhatwarfare
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', '// ===END ICANN DOMAINS===']
NO_ACCESS = {'error': "You don't have access to API. If you need API access please register: "
                      "https://grayhatwarfare.com/register."}


class TestModuleGrayhatWarfare(unittest.TestCase):

    def test_opts(self):
        module = sfp_grayhatwarfare()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_grayhatwarfare()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_grayhatwarfare()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_grayhatwarfare()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_grayhatwarfare()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'INTERNET_NAME'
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

    def harness(self, **opts):
        return ModuleHarness(sfp_grayhatwarfare, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, 'pause': 0, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_no_api_key_should_make_no_request(self):
        with self.harness() as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)

    def test_handleEvent_matching_buckets_should_be_reported_open(self):
        with self.harness(api_key='k') as h:
            h.route(r'^https://buckets\.grayhatwarfare\.com/api/v2/buckets\?keywords=spiderfoot&start=0&limit=1000$',
                    json=fixture_json('sfp_grayhatwarfare/buckets_spiderfoot.json'))
            h.run('DOMAIN_NAME', 'spiderfoot.net')

            self.assertEqual(['spiderfoot-backups.s3-eu-west-1.amazonaws.com',
                              'spiderfootassets.blob.core.windows.net/public',
                              'www.spiderfoot.net.s3.amazonaws.com'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual(['spiderfoot-backups.s3-eu-west-1.amazonaws.com: 2944 files found.',
                              'spiderfootassets.blob.core.windows.net/public: 12 files found.',
                              'www.spiderfoot.net.s3.amazonaws.com: 3 files found.'], h.data('CLOUD_STORAGE_BUCKET_OPEN'))
            # Open events hang off their bucket, as correlations/cloud_bucket_open_related.yaml expects.
            for opened, bucket in zip(h.emitted('CLOUD_STORAGE_BUCKET_OPEN'), h.emitted('CLOUD_STORAGE_BUCKET'), strict=True):
                self.assertIs(bucket, opened.sourceEvent)
                self.assertEqual('DOMAIN_NAME', bucket.sourceEvent.eventType)
            raw = [json.loads(d) for d in h.data('RAW_RIR_DATA')]
            self.assertEqual([432, 65434, 7781], [r['id'] for r in raw])

            req = h.requests[0]
            self.assertEqual('Bearer k', req['headers']['Authorization'])
            self.assertNotIn('access_token', req['url'])
            self.assertEqual(1, len(h.requests))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_docs_example_dotted_bucket_name_should_match(self):
        with self.harness(api_key='k') as h:
            h.route(r'api/v2/buckets\?keywords=photos&', json=fixture_json('sfp_grayhatwarfare/buckets_docs_example.json'))
            h.run('DOMAIN_NAME', 'photos.com')
            self.assertEqual(['1.photos.s3-us-west-1.amazonaws.com'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual(['1.photos.s3-us-west-1.amazonaws.com: 0 files found.'], h.data('CLOUD_STORAGE_BUCKET_OPEN'))

    def test_handleEvent_should_page_until_results_are_exhausted(self):
        data = fixture_json('sfp_grayhatwarfare/buckets_spiderfoot.json')
        page1 = {**data, 'meta': {'results': 3}, 'buckets': data['buckets'][:2]}
        page2 = {**data, 'meta': {'results': 3}, 'buckets': data['buckets'][2:3]}
        with self.harness(api_key='k', per_page=2, max_pages=5) as h:
            h.route(r'start=0&limit=2$', json=page1)
            h.route(r'start=2&limit=2$', json=page2)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(2, len(h.requests))
            self.assertEqual(3, len(h.data('CLOUD_STORAGE_BUCKET')))
            self.assertEqual([], h.unmatched)

    def test_handleEvent_should_stop_at_max_pages(self):
        data = fixture_json('sfp_grayhatwarfare/buckets_spiderfoot.json')
        page = {**data, 'meta': {'results': 5000}, 'buckets': data['buckets'][:2]}
        with self.harness(api_key='k', per_page=2, max_pages=2) as h:
            h.route(r'api/v2/buckets', json=page)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(2, len(h.requests))
            # The same buckets on both pages are reported once.
            self.assertEqual(2, len(h.data('CLOUD_STORAGE_BUCKET')))

    def test_handleEvent_per_page_is_clamped_to_the_api_limit(self):
        data = fixture_json('sfp_grayhatwarfare/buckets_spiderfoot.json')
        with self.harness(api_key='k', per_page=5000, max_pages=3) as h:
            h.route(r'api/v2/buckets', json=data)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            # Five buckets are fewer than the 1000 asked for, so that was the last page.
            self.assertEqual(['https://buckets.grayhatwarfare.com/api/v2/buckets?keywords=spiderfoot&start=0&limit=1000'],
                             h.urls())

    def test_handleEvent_unreachable_api_should_set_errorState(self):
        with self.harness(api_key='k') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.unmatched))

    def test_handleEvent_rejected_key_should_set_errorState(self):
        with self.harness(api_key='bad') as h:
            h.route(r'api/v2/buckets', code=401, json=NO_ACCESS)
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.org'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_malformed_or_empty_response_should_emit_nothing(self):
        for body in ['<html>Bad gateway</html>', '[]', '{"meta": {"results": 0}, "buckets": []}', '{"buckets": null}']:
            with self.harness(api_key='k') as h:
                h.route(r'api/v2/buckets', text=body)
                self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'), body)
                self.assertFalse(h.module.errorState, body)
