import unittest

from spiderfoot import SpiderFootHelpers
from test.live.conftest import live_fetch

UBUNTU = 'https://keyserver.ubuntu.com/pks/lookup'
EARTH = 'https://the.earth.li/pks/lookup'


class TestLivePgp(unittest.TestCase):
    """The default HKP key servers of sfp_pgp still answer as the module expects."""

    def test_ubuntu_index_lists_user_id_addresses(self):
        res = live_fetch(f'{UBUNTU}?fingerprint=on&op=index&search=security.debian.org', timeout=30)
        self.assertEqual('200', res['code'])
        self.assertIn('team@security.debian.org', SpiderFootHelpers.extractEmailsFromText(res['content']))

    def test_ubuntu_get_returns_armoured_key(self):
        res = live_fetch(f'{UBUNTU}?op=get&search=security@debian.org', timeout=30)
        self.assertEqual('200', res['code'])
        self.assertTrue(SpiderFootHelpers.extractPgpKeysFromText(res['content']))

    def test_ubuntu_no_match_is_a_404(self):
        res = live_fetch(f'{UBUNTU}?op=get&search=nobody@spiderfoot.net', timeout=30)
        self.assertEqual('404', res['code'])

    def test_earth_li_index_and_get(self):
        res = live_fetch(f'{EARTH}?fingerprint=on&op=index&search=team@security.debian.org', timeout=30)
        self.assertEqual('200', res['code'])
        self.assertIn('team@security.debian.org', SpiderFootHelpers.extractEmailsFromText(res['content']))
        res = live_fetch(f'{EARTH}?op=get&search=team@security.debian.org', timeout=30)
        self.assertEqual('200', res['code'])
        self.assertTrue(SpiderFootHelpers.extractPgpKeysFromText(res['content']))
