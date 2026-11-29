import unittest

from modules.sfp_comodo import sfp_comodo
from sflib import SpiderFoot
from test.live.conftest import live_fetch


class TestLiveComodo(unittest.TestCase):
    """Comodo Secure DNS, as queried by sfp_comodo.

    Blocked hosts are not refused: they resolve to the warning page
    warn.recursive.dnsbycomodo.com. The servers drop many UDP queries, so each
    lookup is retried a few times before the check gives up.
    """

    def module(self):
        module = sfp_comodo()
        module.setup(SpiderFoot({'_debug': False, '__logging': False}), dict())
        return module

    def first_answer(self, module, host, attempts=3):
        for _ in range(attempts):
            for nameserver in module.nameservers:
                res = module.query(nameserver, host)
                if res is not None:
                    return res
        raise self.failureException(f"no Comodo Secure DNS server answered for {host}")

    def test_warning_page_address_is_the_one_the_module_matches(self):
        sf = SpiderFoot({'_debug': False, '__logging': False})
        addrs = [a for a in sf.resolveHost('warn.recursive.dnsbycomodo.com') if sf.validIP(a)]
        self.assertTrue(addrs)
        self.assertTrue(set(addrs) <= set(sfp_comodo.blockAddresses), addrs)

    def test_phishing_test_domain_is_sent_to_warning_page(self):
        # Only some of the servers filter, and any of them may drop the query.
        module = self.module()
        seen = []
        for _ in range(3):
            for nameserver in module.nameservers:
                seen.append(module.query(nameserver, 'internetbadguys.com'))
                if seen[-1]:
                    return
        self.fail(f"no Comodo Secure DNS server sent internetbadguys.com to the warning page: {seen}")

    def test_unfiltered_host_resolves_normally(self):
        module = self.module()
        self.assertIs(False, self.first_answer(module, 'example.com'))

    def test_warning_page_still_served(self):
        res = live_fetch('http://warn.recursive.dnsbycomodo.com/?host=internetbadguys.com')
        self.assertEqual('200', res['code'])
        self.assertIn('Unsafe Website Blocked', res['content'])
