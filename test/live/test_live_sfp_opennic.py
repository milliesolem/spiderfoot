import unittest

import dns.resolver

from modules.sfp_opennic import sfp_opennic
from sflib import SpiderFoot
from test.live.conftest import UA, live_fetch


class TestLiveOpenNic(unittest.TestCase):
    """OpenNIC GeoIP server list API and Tier 2 resolvers, as used by sfp_opennic."""

    def module(self):
        module = sfp_opennic()
        sf = SpiderFoot({'_debug': False, '__logging': False, '_useragent': UA, '_fetchtimeout': 20, '_socks1type': ''})
        sf.cacheGet = lambda label, hours: None
        sf.cachePut = lambda label, data: None
        module.setup(sf, {'_useragent': UA, '_fetchtimeout': 20})
        return module

    def test_server_list_api_returns_bare_ipv4_list(self):
        res = live_fetch('https://api.opennicproject.org/geoip/?bare&ipv=4&res=5&pct=95')
        self.assertEqual('200', res['code'])
        servers = self.module().parseNameservers(res['content'])
        self.assertTrue(servers, res['content'])
        self.assertEqual(len(servers), len(res['content'].split()))

    def test_listed_servers_resolve_opennic_tlds(self):
        module = self.module()
        self.assertNotEqual(module.fallbackNameservers, module.queryNameservers())
        addrs = module.queryOpenNIC('opennic.glue')
        self.assertTrue([a for a in addrs if module.sf.validIP(a)], addrs)
        self.assertTrue([a for a in addrs if module.sf.validIP6(a)], addrs)

    def test_most_fallback_servers_still_answer(self):
        answering = []
        for server in sfp_opennic.fallbackNameservers:
            res = dns.resolver.Resolver(configure=False)
            res.nameservers = [server]
            res.lifetime = 5
            try:
                if res.resolve('opennic.glue', 'A'):
                    answering.append(server)
            except Exception:
                continue
        self.assertGreaterEqual(len(answering), len(sfp_opennic.fallbackNameservers) // 2, answering)

    def test_tlds_still_delegated_in_opennic_root(self):
        module = self.module()
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = module.queryNameservers()
        for tld in module.tlds():
            try:
                res.resolve(f"{tld}.", 'NS')
            except dns.resolver.NoAnswer:
                pass  # the name exists, it just has no NS records of its own
            except dns.resolver.NXDOMAIN:
                self.fail(f".{tld} is no longer in the OpenNIC root")
