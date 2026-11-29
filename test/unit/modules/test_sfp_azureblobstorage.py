# Fixtures (sfp_azureblobstorage/), anonymous requests captured 2026-11-29 against
# Microsoft's public Azure Open Datasets account:
#   account_root.xml           - https://azureopendatastorage.blob.core.windows.net (400
#                                InvalidQueryParameterValue: the account exists).
#   container_list.xml         - .../nyctlc?restype=container&comp=list&maxresults=3 with
#                                x-ms-version: 2021-08-06 (200 EnumerationResults, three blobs).
#   container_list_denied.xml  - .../zzqxnonexist?restype=container&comp=list (401
#                                NoAuthenticationInformation: no anonymous access).
# Unknown account names do not resolve at all (curl: Could not resolve host), so the
# module resolves each candidate first and only fetches the ones that resolve.
import unittest

from modules.sfp_azureblobstorage import sfp_azureblobstorage
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', '// ===END ICANN DOMAINS===']


def xml(name, code):
    return {'text': fixture_text(f'sfp_azureblobstorage/{name}.xml'), 'code': code}


def record_lookups(h):
    """Make every name unresolvable and record the names the module looks up."""
    looked = []
    h.sf.resolveHost = lambda host: looked.append(host) or []
    h.sf.resolveHost6 = lambda host: []
    return looked


class TestModuleAzureblobstorage(unittest.TestCase):

    def test_opts(self):
        module = sfp_azureblobstorage()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_azureblobstorage()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_azureblobstorage()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_azureblobstorage()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_azureblobstorage, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_domain_should_report_existing_accounts(self):
        with self.harness() as h:
            h.dns_answer('A', 'spiderfootdev.blob.core.windows.net', ['20.209.75.225'])
            h.route(r'^https://spiderfootdev\.blob\.core\.windows\.net$', **xml('account_root', 400))
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(['https://spiderfootdev.blob.core.windows.net'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual([], h.data('CLOUD_STORAGE_BUCKET_OPEN'))
            # Only the name that resolves is fetched.
            self.assertEqual(['https://spiderfootdev.blob.core.windows.net'], h.urls())
            self.assertEqual('DOMAIN_NAME', h.emitted('CLOUD_STORAGE_BUCKET')[0].sourceEvent.eventType)

    def test_handleEvent_only_valid_account_names_are_tried_including_the_last_batch(self):
        with self.harness(_maxthreads=20) as h:
            looked = record_lookups(h)
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            urls = [f'https://{host}' for host in looked]
            # 17 hyphen-free names per keyword ("-dev" etc. are not valid account names).
            self.assertEqual(34, len(urls))
            self.assertEqual(34, len(set(urls)))
            self.assertFalse([u for u in urls if '-' in u])
            self.assertIn('https://spiderfootdevelopment.blob.core.windows.net', urls)
            # Exactly 24 characters, the longest valid account name.
            self.assertIn('https://spiderfootnetdevelopment.blob.core.windows.net', urls)

    def test_handleEvent_too_long_names_are_skipped(self):
        with self.harness(suffixes='prod12345678') as h:
            looked = record_lookups(h)
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            # spiderfootnetprod12345678 has 25 characters, one too many.
            self.assertEqual(sorted(['spiderfootnet.blob.core.windows.net',
                                     'spiderfoot.blob.core.windows.net',
                                     'spiderfootprod12345678.blob.core.windows.net']), sorted(looked))

    def test_handleEvent_unresolvable_accounts_should_emit_nothing(self):
        with self.harness(suffixes='dev') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            # Names that do not resolve are never fetched, so no connection
            # failure reaches the scan's error log.
            self.assertEqual([], h.requests)

    def test_handleEvent_aaaa_only_account_should_be_checked(self):
        with self.harness(suffixes='dev') as h:
            h.dns_answer('AAAA', 'spiderfoot.blob.core.windows.net', ['2603:1030:b:3::48'])
            h.route(r'^https://spiderfoot\.blob\.core\.windows\.net$', **xml('account_root', 400))
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(['https://spiderfoot.blob.core.windows.net'], h.data('CLOUD_STORAGE_BUCKET'))

    def test_handleEvent_answer_not_from_azure_should_not_count(self):
        # A resolver that rewrites NXDOMAIN to a search page, or a proxy error page.
        with self.harness(suffixes='dev') as h:
            for name in ['spiderfootnet', 'spiderfootnetdev', 'spiderfoot', 'spiderfootdev']:
                h.dns_answer('A', f'{name}.blob.core.windows.net', ['198.51.100.7'])
            h.route(r'blob\.core\.windows\.net', code=200, text='<html>Search results for your lookup</html>')
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertEqual(4, len(h.requests))

    def test_handleEvent_azure_answer_without_body_counts_by_request_id(self):
        with self.harness(suffixes='dev') as h:
            h.dns_answer('A', 'spiderfoot.blob.core.windows.net', ['20.209.75.225'])
            h.route(r'^https://spiderfoot\.blob\.core\.windows\.net$', code=400, text='',
                    headers={'x-ms-request-id': '4068cb75-001e-0025-3ad6-7f20c7000000'})
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(['https://spiderfoot.blob.core.windows.net'], h.data('CLOUD_STORAGE_BUCKET'))

    def test_handleEvent_linked_url_with_public_container_should_report_open(self):
        with self.harness() as h:
            h.route(r'^https://spiderfoot\.blob\.core\.windows\.net/assets\?restype=container&comp=list$',
                    **xml('container_list', 200))
            link = h.event('LINKED_URL_EXTERNAL', 'https://spiderfoot.blob.core.windows.net/assets/img/logo.png')
            h.module.handleEvent(link)

            self.assertEqual(['spiderfoot.blob.core.windows.net'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual(['spiderfoot.blob.core.windows.net/assets: 3 files found.'],
                             h.data('CLOUD_STORAGE_BUCKET_OPEN'))
            bucket = h.emitted('CLOUD_STORAGE_BUCKET')[0]
            self.assertIs(link, bucket.sourceEvent)
            self.assertIs(bucket, h.emitted('CLOUD_STORAGE_BUCKET_OPEN')[0].sourceEvent)
            self.assertEqual({'x-ms-version': '2021-08-06'}, h.requests[0]['headers'])

    def test_handleEvent_linked_url_with_private_container_should_report_account_only(self):
        with self.harness() as h:
            h.route(r'restype=container', **xml('container_list_denied', 401))
            h.run('LINKED_URL_EXTERNAL', 'https://spiderfoot.blob.core.windows.net/private/report.pdf')
            h.run('LINKED_URL_EXTERNAL', 'https://spiderfoot.blob.core.windows.net/private/other.pdf')
            self.assertEqual(['spiderfoot.blob.core.windows.net'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual([], h.data('CLOUD_STORAGE_BUCKET_OPEN'))
            # Each container is only listed once.
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_linked_account_without_container_should_not_list(self):
        with self.harness() as h:
            h.run('LINKED_URL_EXTERNAL', 'https://spiderfoot.blob.core.windows.net/')
            h.run('LINKED_URL_EXTERNAL', 'https://www.spiderfoot.net/blob.core.windows.net')
            self.assertEqual(['spiderfoot.blob.core.windows.net'], h.data('CLOUD_STORAGE_BUCKET'))
            self.assertEqual([], h.requests)
