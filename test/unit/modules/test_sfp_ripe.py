# Fixtures (test/unit/modules/fixtures/sfp_ripe/), all real RIPEstat Data API replies captured
# 2026-11-29 and trimmed to the envelope fields plus 'data' (whois remarks, import/export and
# last-modified lines and all but the first announcement timeline were dropped):
#   network_info_1.1.1.1.json        /data/network-info/data.json?resource=1.1.1.1
#   network_info_193.0.6.139.json    /data/network-info/data.json?resource=193.0.6.139
#   network_info_192.0.2.1.json      /data/network-info/data.json?resource=192.0.2.1 (unrouted: empty prefix)
#   network_info_invalid.json        /data/network-info/data.json?resource=notanip (HTTP 400, status "error")
#   whois_1.1.1.0_24.json            /data/whois/data.json?resource=1.1.1.0/24
#   whois_193.0.0.0_21.json          /data/whois/data.json?resource=193.0.0.0/21
#   whois_3333.json                  /data/whois/data.json?resource=3333
#   announced_prefixes_AS3333.json   /data/announced-prefixes/data.json?resource=AS3333
import re
import unittest
import urllib.parse

from modules.sfp_ripe import sfp_ripe
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', '// ===END ICANN DOMAINS===']
STAT = r'^https://stat\.ripe\.net/data/'


def call(name, resource):
    return STAT + name + r'/data\.json\?resource=' + re.escape(urllib.parse.quote(resource, safe='')) + r'&sourceapp=spiderfoot$'


class TestModuleRipe(unittest.TestCase):

    def test_opts(self):
        module = sfp_ripe()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_ripe()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_ripe()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_ripe()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target='spiderfoot.net', target_type='INTERNET_NAME'):
        return ModuleHarness(sfp_ripe, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS},
                             target_value=target, target_type=target_type)

    def test_handleEvent_ip_in_foreign_netblock_emits_netblock_member(self):
        with self.harness() as h:
            h.route(call('network-info', '1.1.1.1'), json=fixture_json('sfp_ripe/network_info_1.1.1.1.json'))
            h.route(call('whois', '1.1.1.0/24'), json=fixture_json('sfp_ripe/whois_1.1.1.0_24.json'))

            events = h.run('IP_ADDRESS', '1.1.1.1')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['NETBLOCK_MEMBER'], [e.eventType for e in events])
            self.assertEqual(['1.1.1.0/24'], h.data('NETBLOCK_MEMBER'))
            self.assertEqual('1.1.1.1', events[0].sourceEvent.data)
            # The whois answer is fetched once and reused for the ownership check.
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_ip_in_target_netblock_emits_netblock_owner(self):
        with self.harness(target='ripe.net') as h:
            h.route(call('network-info', '193.0.6.139'), json=fixture_json('sfp_ripe/network_info_193.0.6.139.json'))
            h.route(call('whois', '193.0.0.0/21'), json=fixture_json('sfp_ripe/whois_193.0.0.0_21.json'))

            h.run('IP_ADDRESS', '193.0.6.139')

            self.assertEqual(['193.0.0.0/21'], h.data('NETBLOCK_OWNER'))
            self.assertEqual({'NETBLOCK_OWNER'}, h.types())

    def test_handleEvent_ipv6_netblock_type(self):
        info = fixture_json('sfp_ripe/network_info_193.0.6.139.json')
        info['data']['prefix'] = '2001:67c:2e8::/48'
        whois = fixture_json('sfp_ripe/whois_193.0.0.0_21.json')
        with self.harness() as h:
            h.route(call('network-info', '2001:67c:2e8:22::c100:68b'), json=info)
            h.route(call('whois', '2001:67c:2e8::/48'), json=whois)

            h.run('IPV6_ADDRESS', '2001:67c:2e8:22::c100:68b')

            self.assertEqual(['2001:67c:2e8::/48'], h.data('NETBLOCKV6_MEMBER'))

    def test_handleEvent_owned_netblock_emits_as_owner_and_raw_whois(self):
        with self.harness(target='ripe.net') as h:
            h.route(call('whois', '193.0.0.0/21'), json=fixture_json('sfp_ripe/whois_193.0.0.0_21.json'))
            h.route(call('whois', '3333'), text=fixture_text('sfp_ripe/whois_3333.json'))

            events = h.run('NETBLOCK_OWNER', '193.0.0.0/21')

            self.assertEqual(['BGP_AS_OWNER', 'RAW_RIR_DATA'], [e.eventType for e in events])
            self.assertEqual(['3333'], h.data('BGP_AS_OWNER'))
            self.assertEqual(fixture_text('sfp_ripe/whois_3333.json'), h.data('RAW_RIR_DATA')[0])

    def test_handleEvent_member_netblock_emits_as_member(self):
        with self.harness() as h:
            h.route(call('whois', '1.1.1.0/24'), json=fixture_json('sfp_ripe/whois_1.1.1.0_24.json'))

            events = h.run('NETBLOCK_MEMBER', '1.1.1.0/24')

            self.assertEqual(['BGP_AS_MEMBER'], [e.eventType for e in events])
            self.assertEqual(['13335'], h.data('BGP_AS_MEMBER'))

    def test_handleEvent_as_owner_lists_announced_prefixes(self):
        with self.harness(target='ripe.net') as h:
            h.route(call('announced-prefixes', 'AS3333'), text=fixture_text('sfp_ripe/announced_prefixes_AS3333.json'))

            h.run('BGP_AS_OWNER', '3333')

            self.assertEqual(['193.0.22.0/23', '193.0.12.0/23', '193.0.18.0/23', '193.0.10.0/23',
                              '193.0.20.0/23', '193.0.0.0/21'], h.data('NETBLOCK_OWNER'))
            self.assertEqual(['2001:67c:2e8::/48', '2a13:27c0::/44'], h.data('NETBLOCKV6_OWNER'))
            self.assertEqual([fixture_text('sfp_ripe/announced_prefixes_AS3333.json')], h.data('RAW_RIR_DATA'))

    def test_handleEvent_as_owner_with_as_prefix_is_normalised(self):
        with self.harness(target='ripe.net') as h:
            h.route(call('announced-prefixes', 'AS3333'), json=fixture_json('sfp_ripe/announced_prefixes_AS3333.json'))

            h.run('BGP_AS_OWNER', 'AS3333')

            self.assertEqual([], h.unmatched)
            self.assertEqual(6, len(h.data('NETBLOCK_OWNER')))

    def test_handleEvent_prefix_without_irr_origin_uses_network_info_asn(self):
        whois = fixture_json('sfp_ripe/whois_1.1.1.0_24.json')
        whois['data']['irr_records'] = []
        with self.harness() as h:
            h.route(call('network-info', '1.1.1.1'), json=fixture_json('sfp_ripe/network_info_1.1.1.1.json'))
            h.route(call('whois', '1.1.1.0/24'), json=whois)

            h.run('IP_ADDRESS', '1.1.1.1')

            self.assertEqual(['1.1.1.0/24'], h.data('NETBLOCK_MEMBER'))

    def test_handleEvent_unrouted_ip_emits_nothing(self):
        with self.harness() as h:
            h.route(call('network-info', '192.0.2.1'), json=fixture_json('sfp_ripe/network_info_192.0.2.1.json'))

            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.1'))
            # No whois query is made for the empty prefix.
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_error_status_emits_nothing(self):
        with self.harness() as h:
            h.route(call('network-info', '1.1.1.1'), text=fixture_text('sfp_ripe/network_info_invalid.json'), code=400)

            self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))

    def test_handleEvent_malformed_or_missing_responses_emit_nothing(self):
        for resp in [dict(text='<html>busy</html>'), dict(text=None, code=None), dict(json=[1, 2])]:
            with self.subTest(resp=resp), self.harness() as h:
                h.route(STAT, **resp)
                self.assertEqual([], h.run('IP_ADDRESS', '1.1.1.1'))
                self.assertEqual([], h.run('NETBLOCK_OWNER', '1.1.1.0/24'))
                self.assertEqual([], h.run('BGP_AS_OWNER', '13335'))

    def test_handleEvent_duplicate_event_is_not_queried_twice(self):
        with self.harness() as h:
            h.route(call('network-info', '1.1.1.1'), json=fixture_json('sfp_ripe/network_info_1.1.1.1.json'))
            h.route(call('whois', '1.1.1.0/24'), json=fixture_json('sfp_ripe/whois_1.1.1.0_24.json'))

            h.run('IP_ADDRESS', '1.1.1.1')
            h.run('IP_ADDRESS', '1.1.1.1')

            self.assertEqual(2, len(h.requests))
            self.assertEqual(1, len(h.data('NETBLOCK_MEMBER')))
