# Fixtures (sfp_abusix/):
#   dns.json - keyed zone, no key was available. "documented" answers follow
#   the test points and return codes published at
#   https://docs.abusix.com/docs/abusix-mail/production-zones and
#   https://docs.abusix.com/docs/abusix-mail/return-codes (fetched 2026-11-29),
#   in sf.resolveHost()'s shape, for the key "testkey". "unkeyed" is the real
#   answer for an unknown key on 2026-11-29: SERVFAIL, so resolveHost returns [].
import unittest

from modules.sfp_abusix import sfp_abusix
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

DNS = fixture_json('sfp_abusix/dns.json')
SFURL = '<SFURL>https://app.abusix.com/lookup/results?q={}</SFURL>'


class TestModuleAbusix(unittest.TestCase):

    def test_opts(self):
        module = sfp_abusix()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_abusix()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_abusix()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_abusix()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_abusix()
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

    def harness(self, answers=DNS['documented'], opts=None, **kwargs):
        h = ModuleHarness(sfp_abusix, self.default_options, opts={'api_key': 'testkey', **(opts or {})}, **kwargs)
        for name, answer in answers.items():
            h.dns_answer('A', name, answer)
        h.errors = []
        h.module.error = h.errors.append
        return h

    @staticmethod
    def names(h):
        """The names the module resolved, after checking each was asked quietly."""
        assert all(lookup['quiet'] for lookup in h.lookups), h.lookups
        return [lookup['name'] for lookup in h.lookups]

    def test_handleEvent_no_api_key_makes_no_lookup(self):
        with self.harness(opts={'api_key': ''}) as h:
            events = h.run('IP_ADDRESS', '127.0.0.4')
        self.assertEqual([], events)
        self.assertEqual([], self.names(h))
        self.assertTrue(h.module.errorState)

    def test_handleEvent_exploit_listing_is_malicious(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '127.0.0.4')
        text = f"Abusix Mail Intelligence - exploit / authbl [127.0.0.4]\n{SFURL.format('127.0.0.4')}"
        self.assertEqual([
            ('BLACKLISTED_IPADDR', text),
            ('MALICIOUS_IPADDR', text),
        ], [(e.eventType, e.data) for e in events])
        # The key is checked against the test point once before the first lookup.
        self.assertEqual([
            '2.0.0.127.testkey.combined.mail.abusix.zone',
            '4.0.0.127.testkey.combined.mail.abusix.zone',
        ], self.names(h))
        self.assertEqual([], h.errors)

    def test_handleEvent_policy_listing_is_blacklisted_not_malicious(self):
        with self.harness() as h:
            events = h.run('AFFILIATE_IPADDR', '127.0.0.12')
        self.assertEqual([
            ('BLACKLISTED_AFFILIATE_IPADDR', f"Abusix Mail Intelligence - policy (missing rDNS) [127.0.0.12]\n{SFURL.format('127.0.0.12')}"),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_test_point_reports_manual_black_listing(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '127.0.0.2')
        malicious = [e.data.split(' [')[0] for e in events if e.eventType == 'MALICIOUS_IPADDR']
        blacklisted = [e.data.split(' [')[0] for e in events if e.eventType == 'BLACKLISTED_IPADDR']
        self.assertEqual({
            'Abusix Mail Intelligence - black',
            'Abusix Mail Intelligence - black (composite/heuristic)',
            'Abusix Mail Intelligence - black (manual listings)',
            'Abusix Mail Intelligence - exploit / authbl',
        }, set(malicious))
        self.assertEqual(4, len(malicious))
        self.assertEqual(set(malicious) | {
            'Abusix Mail Intelligence - policy (generic rDNS)',
            'Abusix Mail Intelligence - policy (missing rDNS)',
        }, set(blacklisted))
        self.assertEqual(6, len(blacklisted))

    def test_handleEvent_ipv6_uses_nibble_format(self):
        with self.harness() as h:
            events = h.run('IPV6_ADDRESS', '::ffff:7f00:2')
        self.assertEqual(['BLACKLISTED_IPADDR', 'MALICIOUS_IPADDR', 'BLACKLISTED_IPADDR', 'MALICIOUS_IPADDR'], [e.eventType for e in events])
        self.assertEqual('2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.testkey.combined.mail.abusix.zone', self.names(h)[-1])

    def test_handleEvent_host_name_is_checked_in_domain_blocklist(self):
        with self.harness() as h:
            events = h.run('INTERNET_NAME', 'spam.test')
        text = f"Abusix Mail Intelligence - dblack [spam.test]\n{SFURL.format('spam.test')}"
        self.assertEqual([
            ('BLACKLISTED_INTERNET_NAME', text),
            ('MALICIOUS_INTERNET_NAME', text),
        ], [(e.eventType, e.data) for e in events])
        self.assertEqual('spam.test.testkey.dblack.mail.abusix.zone', self.names(h)[-1])

    def test_handleEvent_whitelisted_host_is_not_reported(self):
        with self.harness() as h:
            events = h.run('CO_HOSTED_SITE', 'trusted.example')
        self.assertEqual([], events)
        self.assertEqual([], h.errors)

    def test_handleEvent_not_listed_emits_nothing(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '127.0.0.1')
        self.assertEqual([], events)
        self.assertFalse(h.module.errorState)

    def test_handleEvent_invalid_key_sets_errorState(self):
        with self.harness(answers=DNS['unkeyed'], opts={'api_key': 'badkey'}) as h:
            events = h.run('IP_ADDRESS', '127.0.0.4')
            h.run('IP_ADDRESS', '127.0.0.12')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertIn('Check the API key', h.errors[0])
        self.assertEqual(['2.0.0.127.badkey.combined.mail.abusix.zone'], self.names(h))

    def test_handleEvent_api_key_never_reaches_logs_or_events(self):
        # sflib's own resolver runs, with debug logging on, over listed,
        # unlisted and policy answers; the key is in every query name.
        options = dict(self.default_options, _debug=True)
        with self.assertLogs('spiderfoot', level='DEBUG') as logs:
            with ModuleHarness(sfp_abusix, options, opts={'api_key': 'testkey', 'checkaffiliates': True},
                               sflib_resolvers=True) as h:
                for name, answer in DNS['documented'].items():
                    h.dns_answer('A', name, answer)
                h.run('IP_ADDRESS', '127.0.0.4')
                h.run('AFFILIATE_IPADDR', '127.0.0.12')
                h.run('IP_ADDRESS', '127.0.0.1')
                h.run('INTERNET_NAME', 'spam.test')
                h.run('INTERNET_NAME', 'clean.example')
        self.assertEqual(6, len(self.names(h)))
        self.assertTrue(all('testkey' in name for name in self.names(h)))
        self.assertIn('MALICIOUS_IPADDR', h.types())
        self.assertIn('BLACKLISTED_INTERNET_NAME', h.types())
        self.assertTrue(any('Unable to resolve host' in r.getMessage() for r in logs.records))
        self.assertEqual([], [r.getMessage() for r in logs.records if 'testkey' in r.getMessage()])
        self.assertEqual([], [e.data for e in h.events if 'testkey' in e.data])
