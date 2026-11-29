# Fixtures (sfp_spamhaus/):
#   dns.json - captured 2026-11-29.
#     "system_resolver": sf.resolveHost() through this host's resolver, which
#     Spamhaus refuses: every name answers 127.255.255.254 (open resolver).
#     "authoritative": the A records d.gns.spamhaus.org returned for the same
#     names when asked directly, written in resolveHost's shape: the 127.0.0.2
#     test point is on SBL, XBL and PBL (127.0.0.2, .4, .10), 127.0.0.9 adds
#     DROP, 127.0.0.10 is PBL only and 127.0.0.1 is not listed (NXDOMAIN).
#   The DQS zone (<key>.zen.dq.spamhaus.net) returns the same codes; its
#   key errors 127.255.255.250/251 come from the zone documentation at
#   https://docs.spamhaus.com/datasets/docs/source/10-data-type-documentation/datasets/040-zones.html
import unittest

from modules.sfp_spamhaus import sfp_spamhaus
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

DNS = fixture_json('sfp_spamhaus/dns.json')


class TestModuleSpamhaus(unittest.TestCase):

    def test_opts(self):
        module = sfp_spamhaus()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_spamhaus()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_spamhaus()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_spamhaus()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, answers, opts=None, zone='zen.spamhaus.org', default_options=None, **kwargs):
        h = ModuleHarness(sfp_spamhaus, default_options or self.default_options, opts=opts, **kwargs)
        for name, answer in answers.items():
            name = name.replace('zen.spamhaus.org', zone)
            h.dns_answer('A', name, [a.replace('zen.spamhaus.org', zone) for a in answer])
        h.errors = []
        h.module.error = h.errors.append
        return h

    @staticmethod
    def names(h):
        """The names the module resolved. Only DQS names (which carry the key) are asked quietly."""
        for lookup in h.lookups:
            assert lookup['quiet'] == lookup['name'].endswith('.zen.dq.spamhaus.net'), lookup
        return [lookup['name'] for lookup in h.lookups]

    def test_handleEvent_drop_listing_is_malicious(self):
        with self.harness(DNS['authoritative']) as h:
            events = h.run('IP_ADDRESS', '127.0.0.9')
        self.assertEqual([
            ('BLACKLISTED_IPADDR', 'Spamhaus (Zen) - Spammer [127.0.0.9]'),
            ('MALICIOUS_IPADDR', 'Spamhaus (Zen) - Spammer [127.0.0.9]'),
            ('BLACKLISTED_IPADDR', 'Spamhaus (Zen) - Hijacked or leased to spammers (DROP) [127.0.0.9]'),
            ('MALICIOUS_IPADDR', 'Spamhaus (Zen) - Hijacked or leased to spammers (DROP) [127.0.0.9]'),
        ], [(e.eventType, e.data) for e in events])
        # The test point is checked once before the first lookup.
        self.assertEqual(['2.0.0.127.zen.spamhaus.org', '9.0.0.127.zen.spamhaus.org'], self.names(h))
        self.assertEqual([], h.errors)

    def test_handleEvent_pbl_listing_is_blacklisted_not_malicious(self):
        with self.harness(DNS['authoritative']) as h:
            events = h.run('AFFILIATE_IPADDR', '127.0.0.10')
        self.assertEqual([
            ('BLACKLISTED_AFFILIATE_IPADDR', 'Spamhaus (Zen) - End-user IP range, should not send mail directly (PBL) [127.0.0.10]'),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_test_point_reports_every_list(self):
        with self.harness(DNS['authoritative']) as h:
            events = h.run('IP_ADDRESS', '127.0.0.2')
        self.assertEqual(sorted([
            ('BLACKLISTED_IPADDR', 'Spamhaus (Zen) - End-user IP range, should not send mail directly (PBL) [127.0.0.2]'),
            ('BLACKLISTED_IPADDR', 'Spamhaus (Zen) - Spammer [127.0.0.2]'),
            ('MALICIOUS_IPADDR', 'Spamhaus (Zen) - Spammer [127.0.0.2]'),
            ('BLACKLISTED_IPADDR', 'Spamhaus (Zen) - Proxies, Trojans, etc. [127.0.0.2]'),
            ('MALICIOUS_IPADDR', 'Spamhaus (Zen) - Proxies, Trojans, etc. [127.0.0.2]'),
        ]), sorted((e.eventType, e.data) for e in events))

    def test_handleEvent_not_listed_emits_nothing(self):
        with self.harness(DNS['authoritative']) as h:
            events = h.run('IP_ADDRESS', '127.0.0.1')
        self.assertEqual([], events)
        self.assertFalse(h.module.errorState)

    def test_handleEvent_open_resolver_sets_errorState(self):
        with self.harness(DNS['system_resolver']) as h:
            events = h.run('IP_ADDRESS', '127.0.0.1')
            h.run('IP_ADDRESS', '127.0.0.9')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(1, len(h.errors))
        self.assertIn('public/open resolver', h.errors[0])
        # Only the test point was looked up; later events are not queried.
        self.assertEqual(['2.0.0.127.zen.spamhaus.org'], self.names(h))

    def test_handleEvent_resolver_hiding_test_point_sets_errorState(self):
        # Google Public DNS answers NXDOMAIN for every Spamhaus name.
        with self.harness({}) as h:
            events = h.run('IP_ADDRESS', '127.0.0.9')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertIn('test point', h.errors[0])

    def test_handleEvent_error_code_during_scan_is_not_a_listing(self):
        answers = dict(DNS['authoritative'])
        answers['7.2.0.192.zen.spamhaus.org'] = ['127.255.255.255', '7.2.0.192.zen.spamhaus.org']
        with self.harness(answers) as h:
            events = h.run('IP_ADDRESS', '192.0.2.7')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertIn('excessive number of queries', h.errors[0])

    def test_handleEvent_dqs_key_queries_dqs_zone(self):
        zone = 'abcdefghijklmnopqrstuvwxyz.zen.dq.spamhaus.net'
        with self.harness(DNS['authoritative'], opts={'api_key': 'abcdefghijklmnopqrstuvwxyz'}, zone=zone) as h:
            events = h.run('IP_ADDRESS', '127.0.0.10')
        self.assertEqual(['BLACKLISTED_IPADDR'], [e.eventType for e in events])
        self.assertEqual([f'2.0.0.127.{zone}', f'10.0.0.127.{zone}'], self.names(h))
        self.assertEqual([], h.errors)

    def test_handleEvent_disabled_dqs_key_sets_errorState(self):
        zone = 'badkey.zen.dq.spamhaus.net'
        with self.harness({'2.0.0.127.zen.spamhaus.org': ['127.255.255.250']}, opts={'api_key': 'badkey'}, zone=zone) as h:
            events = h.run('IP_ADDRESS', '127.0.0.9')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(['Spamhaus DQS key is disabled'], h.errors)

    def test_handleEvent_unknown_dqs_key_sets_errorState(self):
        # DQS answers SERVFAIL for an unknown key (probed 2026-11-29), so resolveHost returns [].
        with self.harness({}, opts={'api_key': 'unknownkey'}, zone='unknownkey.zen.dq.spamhaus.net') as h:
            events = h.run('IP_ADDRESS', '127.0.0.9')
            h.run('IP_ADDRESS', '127.0.0.10')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(1, len(h.errors))
        self.assertIn('Check the DQS key', h.errors[0])
        self.assertEqual(['2.0.0.127.unknownkey.zen.dq.spamhaus.net'], self.names(h))

    def test_handleEvent_netblock_checks_each_address(self):
        with self.harness(DNS['authoritative']) as h:
            events = h.run('NETBLOCK_OWNER', '127.0.0.8/30')
        self.assertEqual(['BLACKLISTED_NETBLOCK', 'MALICIOUS_NETBLOCK', 'BLACKLISTED_NETBLOCK', 'MALICIOUS_NETBLOCK', 'BLACKLISTED_NETBLOCK'],
                         [e.eventType for e in events])
        self.assertEqual(['127.0.0.9', '127.0.0.9', '127.0.0.9', '127.0.0.9', '127.0.0.10'],
                         [e.data.split('[')[1].rstrip(']') for e in events])

    def test_handleEvent_dqs_key_never_reaches_logs_or_events(self):
        # sflib's own resolver runs, with debug logging on; the key is in every DQS query name.
        key = 'abcdefghijklmnopqrstuvwxyz'
        zone = f'{key}.zen.dq.spamhaus.net'
        options = dict(self.default_options, _debug=True)
        with self.assertLogs('spiderfoot', level='DEBUG') as logs:
            with self.harness(DNS['authoritative'], opts={'api_key': key, 'checkaffiliates': True}, zone=zone,
                              default_options=options, sflib_resolvers=True) as h:
                h.run('IP_ADDRESS', '127.0.0.9')
                h.run('AFFILIATE_IPADDR', '127.0.0.10')
                h.run('IP_ADDRESS', '127.0.0.1')
        self.assertEqual(4, len(self.names(h)))
        self.assertTrue(all(lookup['quiet'] for lookup in h.lookups))
        self.assertIn('MALICIOUS_IPADDR', h.types())
        self.assertIn('BLACKLISTED_AFFILIATE_IPADDR', h.types())
        self.assertTrue(any('Unable to resolve host' in r.getMessage() for r in logs.records))
        self.assertEqual([], [r.getMessage() for r in logs.records if key in r.getMessage()])
        self.assertEqual([], [e.data for e in h.events if key in e.data])

    def test_handleEvent_public_zone_lookups_are_logged(self):
        # Without a key nothing in the name is secret, so sflib may name it.
        options = dict(self.default_options, _debug=True)
        with self.assertLogs('spiderfoot', level='DEBUG') as logs:
            with self.harness(DNS['authoritative'], default_options=options, sflib_resolvers=True) as h:
                h.run('IP_ADDRESS', '127.0.0.9')
        self.assertFalse(any(lookup['quiet'] for lookup in h.lookups))
        self.assertTrue(any('9.0.0.127.zen.spamhaus.org' in r.getMessage() for r in logs.records))
