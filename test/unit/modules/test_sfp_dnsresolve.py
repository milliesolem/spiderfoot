# Fixtures (test/unit/modules/fixtures/sfp_dnsresolve/), captured 2026-11-29:
#   python.org.json          - A/AAAA answers for python.org hosts and the PTR
#                              answers of mail.python.org's addresses (dnspython,
#                              system resolver)
#   www.python.org.html      - https://www.python.org/ fetched with a browser UA,
#                              trimmed to the head and the lines linking to hosts
#   public_suffix_list.dat   - trimmed excerpt of the Public Suffix List
import unittest

from modules.sfp_dnsresolve import sfp_dnsresolve
from netaddr import IPNetwork
from sflib import SpiderFoot
from spiderfoot import SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

TLDS = fixture_text('sfp_dnsresolve/public_suffix_list.dat').splitlines()
DNS = fixture_json('sfp_dnsresolve/python.org.json')


def load_dns(h):
    for kind, answers in DNS.items():
        for host, addrs in answers.items():
            h.dns_answer(kind, host, addrs)


class TestModuleDnsResolve(unittest.TestCase):

    def test_opts(self):
        module = sfp_dnsresolve()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_dnsresolve()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_dnsresolve()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_dnsresolve()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target='python.org', target_type='INTERNET_NAME', **opts):
        h = ModuleHarness(sfp_dnsresolve, self.default_options,
                          opts={**self.default_options, '_internettlds': TLDS, **opts},
                          target_value=target, target_type=target_type)
        load_dns(h)
        return h

    def test_handleEvent_internet_name_resolves_addresses_and_domain(self):
        with self.harness() as h:
            h.run('INTERNET_NAME', 'www.python.org')
            self.assertCountEqual(DNS['A']['www.python.org'], h.data('IP_ADDRESS'))
            self.assertCountEqual(DNS['AAAA']['www.python.org'], h.data('IPV6_ADDRESS'))
            self.assertEqual(['python.org'], h.data('DOMAIN_NAME'))
            self.assertEqual({'IP_ADDRESS', 'IPV6_ADDRESS', 'DOMAIN_NAME'}, h.types())
            self.assertTrue(all(e.sourceEvent.data == 'www.python.org' for e in h.emitted()))

    def test_handleEvent_ip_address_reverse_resolves(self):
        with self.harness() as h:
            h.run('IP_ADDRESS', '188.166.95.178')
            self.assertEqual(['mail.python.org'], h.data('INTERNET_NAME'))
            self.assertEqual(['python.org'], h.data('DOMAIN_NAME'))
            self.assertEqual(['2a03:b0c0:2:d0::71:1'], h.data('IPV6_ADDRESS'))
            self.assertEqual({'INTERNET_NAME', 'DOMAIN_NAME', 'IPV6_ADDRESS'}, h.types())
            name = h.emitted('INTERNET_NAME')[0]
            self.assertEqual('188.166.95.178', name.sourceEvent.data)
            self.assertIs(name, h.emitted('IPV6_ADDRESS')[0].sourceEvent)

    def test_handleEvent_web_content_hosts(self):
        with self.harness() as h:
            h.run('TARGET_WEB_CONTENT', fixture_text('sfp_dnsresolve/www.python.org.html'))
            self.assertCountEqual(
                ['analytics.python.org', 'www.python.org', 'docs.python.org',
                 'wiki.python.org', 'translations.python.org', 'peps.python.org', 'blog.python.org',
                 'jobs.python.org', 'devguide.python.org', 'mail.python.org', 'status.python.org',
                 'policies.python.org'],
                h.data('INTERNET_NAME'))
            self.assertEqual(['python.org'], h.data('DOMAIN_NAME'))
            self.assertEqual([], h.data('INTERNET_NAME_UNRESOLVED'))
            # planetpython.org is linked from the page but is not under python.org
            self.assertNotIn('planetpython.org', h.data('INTERNET_NAME') + h.data('AFFILIATE_INTERNET_NAME'))

    def test_handleEvent_raw_content_host_boundaries(self):
        content = ("wiki.python.org hosts the wiki. Not ours: mail.python-org.com, "
                   "www.python.org.evil.example and xpython.org; ours: <a href='https://docs.python.org/3/'>")
        with self.harness() as h:
            h.run('RAW_RIR_DATA', content)
            # The host at offset 0 used to be missed, and the unescaped "." in
            # the pattern turned mail.python-org.com into "mail.python-org".
            self.assertEqual(['wiki.python.org', 'docs.python.org'], h.data('INTERNET_NAME'))
            self.assertEqual([], h.data('INTERNET_NAME_UNRESOLVED'))

    def test_handleEvent_raw_content_unresolved_host(self):
        with self.harness() as h:
            h.run('TCP_PORT_OPEN_BANNER', '220 legacy-mx.python.org ESMTP Postfix')
            self.assertEqual(['legacy-mx.python.org'], h.data('INTERNET_NAME_UNRESOLVED'))
            self.assertEqual([], h.data('INTERNET_NAME'))

    def test_handleEvent_raw_content_without_target_name(self):
        with self.harness() as h:
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', '<a href="https://planetpython.org/">Planet</a>'))

    def test_handleEvent_unresolvable_name_emits_nothing(self):
        with self.harness() as h:
            self.assertEqual([], h.run('INTERNET_NAME', 'nonexistent.python.org'))

    def test_handleEvent_ip_without_ptr_emits_nothing(self):
        with self.harness() as h:
            self.assertEqual([], h.run('IP_ADDRESS', '151.101.0.223'))

    def test_handleEvent_affiliate_name_translates_to_domain(self):
        with self.harness() as h:
            # A answers of mail.protonmail.ch captured 2026-11-29 (see sfp_dnsraw/hosts.json)
            h.dns_answer('A', 'mail.protonmail.ch', ['176.119.200.128', '185.205.70.128', '185.70.42.128'])
            h.run('AFFILIATE_INTERNET_NAME', 'mail.protonmail.ch')
            self.assertEqual([], h.emitted('INTERNET_NAME'))
            # The domain used to be reported twice: once as a translation and
            # again when the resolved affiliate name was processed.
            self.assertEqual(['protonmail.ch'], h.data('AFFILIATE_DOMAIN_NAME'))
            self.assertCountEqual(['176.119.200.128', '185.205.70.128', '185.70.42.128'], h.data('AFFILIATE_IPADDR'))
            self.assertEqual({'AFFILIATE_DOMAIN_NAME', 'AFFILIATE_IPADDR'}, h.types())

    def test_handleEvent_affiliate_reverse_dns_name_to_ip(self):
        with self.harness() as h:
            h.run('AFFILIATE_INTERNET_NAME', '31.5.172.167.in-addr.arpa')
            self.assertEqual(['167.172.5.31'], h.data('AFFILIATE_IPADDR'))

    def test_netblock_network_and_broadcast_are_skipped_only(self):
        net = IPNetwork('10.255.3.0/24')
        self.assertTrue(sfp_dnsresolve.isNetworkOrBroadcast(net.network, net))
        self.assertTrue(sfp_dnsresolve.isNetworkOrBroadcast(net.broadcast, net))
        self.assertFalse(sfp_dnsresolve.isNetworkOrBroadcast(net[1], net))
        one = IPNetwork('127.0.0.1/32')
        self.assertFalse(sfp_dnsresolve.isNetworkOrBroadcast(one.network, one))

        with self.harness() as h:
            # Every address of 10.255.3.0/24 used to be skipped for containing "255".
            targets = h.module.resolveTargets(SpiderFootTarget('10.255.3.0/30', 'NETBLOCK_OWNER'), False)
            self.assertCountEqual(['10.255.3.1', '10.255.3.2'], targets)

    def test_handleEvent_netblock_reverse_lookups(self):
        with self.harness(target='188.166.95.176/30', target_type='NETBLOCK_OWNER') as h:
            h.run('NETBLOCK_OWNER', '188.166.95.176/30')
            self.assertEqual(['mail.python.org'], h.data('INTERNET_NAME'))

    def test_enrichTarget_survives_bad_ptr_names(self):
        with self.harness(target='188.166.95.178', target_type='IP_ADDRESS') as h:
            h.dns_answer('PTR', '188.166.95.178', ['mail.python.org', 'bad..python.org'])
            target = h.module.enrichTarget(SpiderFootTarget('188.166.95.178', 'IP_ADDRESS'))
            self.assertIn('mail.python.org', target.getNames())
            self.assertIn('bad..python.org', target.getNames())

    def test_handleEvent_raw_dns_records_underscore_names_are_not_hosts(self):
        # SRV, DMARC and SPF policy names used to yield their tails as hosts
        # (tcp.python.org, dmarc.python.org, spf.python.org).
        content = ('_dmarc.python.org. 300 IN TXT "v=DMARC1; p=reject"\n'
                   '_sip._tcp.python.org. 300 IN SRV 0 0 5060 sip.python.org.\n'
                   'python.org. 300 IN TXT "v=spf1 include:_spf.python.org ~all"\n'
                   'bad..python.org and ..python.org are not hosts; *.wiki.python.org is\n')
        with self.harness() as h:
            h.run('RAW_DNS_RECORDS', content)
            self.assertEqual(['wiki.python.org'], h.data('INTERNET_NAME'))
            self.assertEqual(['sip.python.org'], h.data('INTERNET_NAME_UNRESOLVED'))
