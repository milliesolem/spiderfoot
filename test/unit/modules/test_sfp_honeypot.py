# Fixtures (sfp_honeypot/):
#   httpbl_answers.json - real http:BL answers for the documented test addresses
#   (https://www.projecthoneypot.org/httpbl_api.php "Test Values"), captured with
#   `dig +short abcdefghijkl.<reversed ip>.dnsbl.httpbl.org A` on 2026-11-29.
import unittest

from modules.sfp_honeypot import sfp_honeypot
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

KEY = 'abcdefghijkl'
ANSWERS = fixture_json('sfp_honeypot/httpbl_answers.json')['answers']


def lookup(ip):
    return f"{KEY}.{'.'.join(reversed(ip.split('.')))}.dnsbl.httpbl.org"


def text(ip, status):
    return f"ProjectHoneyPot ({ip}): {status}\n<SFURL>https://www.projecthoneypot.org/ip_{ip}</SFURL>"


class TestModuleHoneypot(unittest.TestCase):

    def test_opts(self):
        module = sfp_honeypot()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_honeypot()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_honeypot()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_honeypot()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_honeypot()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'IP_ADDRESS'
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
        h = ModuleHarness(sfp_honeypot, self.default_options, opts={**self.default_options, 'api_key': KEY, **opts},
                          target_value='127.1.1.1', target_type='IP_ADDRESS')
        for ip, answer in ANSWERS.items():
            h.dns_answer('A', lookup(ip), answer)
        return h

    def test_handleEvent_suspicious_ip_should_emit_malicious_and_blacklisted(self):
        with self.harness() as h:
            h.run('IP_ADDRESS', '127.1.1.1')
            expected = text('127.1.1.1', "Suspicious\nLast Activity: 1 days ago\nThreat Level: 1")
            self.assertEqual([expected], h.data('MALICIOUS_IPADDR'))
            self.assertEqual([expected], h.data('BLACKLISTED_IPADDR'))
            self.assertEqual({'MALICIOUS_IPADDR', 'BLACKLISTED_IPADDR'}, h.types())

    def test_handleEvent_visitor_type_bitset_is_decoded(self):
        with self.harness() as h:
            h.run('AFFILIATE_IPADDR', '127.1.1.6')
            h.run('AFFILIATE_IPADDR', '127.1.1.7')
            self.assertEqual([
                text('127.1.1.6', "Harvester & Comment Spammer\nLast Activity: 1 days ago\nThreat Level: 1"),
                text('127.1.1.7', "Suspicious & Harvester & Comment Spammer\nLast Activity: 1 days ago\nThreat Level: 1"),
            ], h.data('MALICIOUS_AFFILIATE_IPADDR'))
            self.assertEqual(2, len(h.data('BLACKLISTED_AFFILIATE_IPADDR')))

    def test_handleEvent_search_engine_skipped_by_default(self):
        with self.harness() as h:
            self.assertEqual([], h.run('IP_ADDRESS', '127.1.1.0'))

    def test_handleEvent_search_engine_reported_when_enabled(self):
        with self.harness(searchengine=True) as h:
            h.run('IP_ADDRESS', '127.1.1.0')
            self.assertEqual([text('127.1.1.0', "Search Engine (AltaVista)")], h.data('MALICIOUS_IPADDR'))

    def test_handleEvent_old_entries_are_filtered_by_timelimit(self):
        with self.harness(timelimit=30) as h:
            self.assertEqual([], h.run('IP_ADDRESS', '127.40.1.1'))
        with self.harness(timelimit=50) as h:
            self.assertEqual(2, len(h.run('IP_ADDRESS', '127.40.1.1')))

    def test_handleEvent_low_scores_are_filtered_by_threatscore(self):
        with self.harness(threatscore=20) as h:
            self.assertEqual([], h.run('IP_ADDRESS', '127.1.10.1'))
            h.run('IP_ADDRESS', '127.1.40.1')
            self.assertEqual([text('127.1.40.1', "Suspicious\nLast Activity: 1 days ago\nThreat Level: 40")], h.data('MALICIOUS_IPADDR'))

    def test_handleEvent_netblock_queries_each_address(self):
        with self.harness() as h:
            h.run('NETBLOCK_OWNER', '127.1.1.0/30')
            self.assertEqual([
                text('127.1.1.1', "Suspicious\nLast Activity: 1 days ago\nThreat Level: 1"),
                text('127.1.1.3', "Suspicious & Harvester\nLast Activity: 1 days ago\nThreat Level: 1"),
            ], h.data('MALICIOUS_NETBLOCK'))
            self.assertEqual(2, len(h.data('BLACKLISTED_NETBLOCK')))

    def test_handleEvent_oversized_netblock_is_skipped(self):
        with self.harness(maxnetblock=24) as h:
            self.assertEqual([], h.run('NETBLOCK_OWNER', '127.1.0.0/16'))

    def test_handleEvent_query_name_in_resolveHost_answer_is_ignored(self):
        # Older SpiderFoot.resolveHost() returned the queried name before the
        # addresses (it flattened socket.gethostbyname_ex()); a non-address
        # answer must not be parsed as one.
        with self.harness() as h:
            h.dns_answer('A', lookup('203.0.113.200'), [lookup('203.0.113.200'), '127.3.25.4'])
            h.run('IP_ADDRESS', '203.0.113.200')
            self.assertEqual([text('203.0.113.200', "Comment Spammer\nLast Activity: 3 days ago\nThreat Level: 25")],
                             h.data('MALICIOUS_IPADDR'))

    def test_handleEvent_unlisted_ip_should_emit_nothing(self):
        with self.harness() as h:
            self.assertEqual([], h.run('IP_ADDRESS', '8.8.4.4'))

    def test_handleEvent_error_answer_should_emit_nothing(self):
        with self.harness() as h:
            h.dns_answer('A', lookup('192.0.2.1'), ['10.0.0.1'])
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.1'))

    def test_handleEvent_without_key_should_not_query_dns(self):
        with ModuleHarness(sfp_honeypot, self.default_options, opts=self.default_options,
                           target_value='127.1.1.1', target_type='IP_ADDRESS') as h:
            self.assertEqual([], h.run('IP_ADDRESS', '127.1.1.1'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.lookups)

    def test_handleEvent_lookups_are_quiet(self):
        with self.harness() as h:
            h.run('NETBLOCK_OWNER', '127.1.1.0/30')
            self.assertEqual([lookup(f'127.1.1.{i}') for i in range(4)], [q['name'] for q in h.lookups])
            self.assertTrue(all(q['quiet'] for q in h.lookups))

    def test_handleEvent_api_key_never_reaches_logs_or_events(self):
        # sflib's own resolver runs, with debug logging on, over listed,
        # unlisted, error and non-address answers; the key starts every query name.
        options = dict(self.default_options, _debug=True)
        with self.assertLogs('spiderfoot', level='DEBUG') as logs:
            with ModuleHarness(sfp_honeypot, options, opts={**self.default_options, 'api_key': KEY},
                               target_value='127.1.1.1', target_type='IP_ADDRESS', sflib_resolvers=True) as h:
                for ip, answer in ANSWERS.items():
                    h.dns_answer('A', lookup(ip), answer)
                h.dns_answer('A', lookup('192.0.2.1'), ['10.0.0.1'])
                h.run('IP_ADDRESS', '127.1.1.1')
                h.run('AFFILIATE_IPADDR', '127.1.1.6')
                h.run('IP_ADDRESS', '8.8.4.4')
                h.run('IP_ADDRESS', '192.0.2.1')
                # A non-address answer that repeats the query name, logged by parseDNS
                h.module.parseDNS(lookup('203.0.113.200'))
        self.assertEqual(4, len(h.lookups))
        self.assertTrue(all(q['quiet'] and KEY in q['name'] for q in h.lookups))
        self.assertIn('MALICIOUS_IPADDR', h.types())
        self.assertIn('MALICIOUS_AFFILIATE_IPADDR', h.types())
        self.assertTrue(any('Unable to resolve host' in r.getMessage() for r in logs.records))
        self.assertEqual([], [r.getMessage() for r in logs.records if KEY in r.getMessage()])
        self.assertEqual([], [e.data for e in h.events if KEY in e.data])
