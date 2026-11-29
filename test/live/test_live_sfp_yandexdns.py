import unittest

from modules.sfp_yandexdns import sfp_yandexdns
from sflib import SpiderFoot


class TestLiveYandexdns(unittest.TestCase):
    """Yandex DNS Family servers, as queried by sfp_yandexdns.

    Blocked hosts get a CNAME to safe1.yandex.ru (infected) or
    safe2.yandex.ru (adult); the module matches the addresses those resolve to.
    """

    def module(self):
        module = sfp_yandexdns()
        module.setup(SpiderFoot({'_debug': False, '__logging': False}), dict())
        return module

    def answers(self, res):
        return SpiderFoot({}).normalizeDNS(res)

    def test_adult_site_resolves_to_adult_block_page(self):
        self.assertEqual(['93.158.134.250'], self.answers(self.module().queryAddr('pornhub.com')))

    def test_block_page_hosts_still_have_the_matched_addresses(self):
        module = self.module()
        self.assertEqual(['213.180.193.250'], self.answers(module.queryAddr('safe1.yandex.ru')))
        self.assertEqual(['93.158.134.250'], self.answers(module.queryAddr('safe2.yandex.ru')))
        self.assertEqual({'213.180.193.250', '93.158.134.250'}, set(module.checks))

    def test_unfiltered_host_resolves_normally(self):
        module = self.module()
        answers = self.answers(module.queryAddr('example.com'))
        self.assertTrue(answers)
        self.assertFalse(set(answers) & set(module.checks))
