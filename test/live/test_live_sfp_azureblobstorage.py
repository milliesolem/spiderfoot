import unittest

from sflib import SpiderFoot
from test.live.conftest import live_fetch

# Microsoft's Azure Open Datasets account and one of its public containers.
ACCOUNT = 'azureopendatastorage.blob.core.windows.net'
MISSING = 'zzqxnonexist8812abc.blob.core.windows.net'


class TestLiveAzureblobstorage(unittest.TestCase):
    """Blob endpoints still behave the way sfp_azureblobstorage relies on."""

    def sf(self):
        return SpiderFoot({'_socks1type': '', '_debug': False, '__logging': False})

    def test_existing_account_resolves_and_answers(self):
        self.assertTrue(self.sf().resolveHost(ACCOUNT))
        res = live_fetch(f'https://{ACCOUNT}')
        self.assertIsNotNone(res['code'])
        # Either marker tells checkSite the answer came from the blob service.
        self.assertIn('<Error>', res['content'])
        self.assertIn('x-ms-request-id', res['headers'])

    def test_unknown_account_does_not_resolve(self):
        sf = self.sf()
        self.assertEqual([], sf.resolveHost(MISSING))
        self.assertEqual([], sf.resolveHost6(MISSING))

    def test_public_container_lists_blobs(self):
        res = live_fetch(f'https://{ACCOUNT}/nyctlc?restype=container&comp=list&maxresults=3',
                         headers={'x-ms-version': '2021-08-06'})
        self.assertEqual('200', res['code'])
        self.assertIn('<EnumerationResults', res['content'])
        self.assertEqual(3, res['content'].count('<Blob>'))
