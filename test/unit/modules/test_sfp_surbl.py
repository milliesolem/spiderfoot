# Fixtures (sfp_surbl/):
#   dns.json - "captured": sf.resolveHost() answers from the system resolver on
#   2026-11-29: the permanent test points test.surbl.org and 127.0.0.2 answer
#   127.0.0.254 (every list bit set), example.com and 127.0.0.1 are not listed.
#   "documented": the same answer shape with bitmask values from
#   https://www.surbl.org/lists (80 = MW + ABUSE, 4 = DM, 1 = access blocked).
import unittest

from modules.sfp_surbl import sfp_surbl
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json

DNS = fixture_json('sfp_surbl/dns.json')
ANSWERS = {**DNS['captured'], **DNS['documented']}

ALL_LISTS = ("DM - Disposable email domain, PH - Phishing, MW - Malware, CT - Click tracker, "
             "ABUSE - Spam and abuse, CR - Cracked site")


def looked_up(h):
    """The names the module resolved with sf.resolveHost, in order."""
    return [q['name'] for q in h.lookups if q['kind'] == 'A']


class TestModuleSurbl(unittest.TestCase):

    def test_opts(self):
        module = sfp_surbl()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_surbl()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_surbl()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_surbl()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, answers=ANSWERS, opts=None):
        h = ModuleHarness(sfp_surbl, self.default_options, opts=opts)
        for name, answer in answers.items():
            h.dns_answer('A', name, answer)
        h.errors = []
        h.module.error = h.errors.append
        return h

    def test_decode_bitmask(self):
        module = sfp_surbl()
        self.assertEqual(['PH - Phishing'], module.decode('127.0.0.8'))
        self.assertEqual(['MW - Malware', 'ABUSE - Spam and abuse'], module.decode('127.0.0.80'))
        self.assertEqual([], module.decode('127.0.0.2'))
        self.assertEqual([], module.decode('2.0.0.127.multi.surbl.org'))
        # Octets other than the first and last are reserved and ignored.
        self.assertEqual(['PH - Phishing'], module.decode('127.0.1.8'))
        self.assertEqual([], module.decode('10.0.0.8'))
        self.assertEqual([], module.decode('surbl.org'))

    def test_handleEvent_answer_with_reserved_octets_set(self):
        with self.harness() as h:
            h.dns_answer('A', 'cracked.example.net.multi.surbl.org', ['127.0.1.128', 'cracked.example.net.multi.surbl.org'])
            events = h.run('INTERNET_NAME', 'cracked.example.net')
        self.assertEqual([
            ('BLACKLISTED_INTERNET_NAME', 'SURBL - CR - Cracked site [cracked.example.net]'),
            ('MALICIOUS_INTERNET_NAME', 'SURBL - CR - Cracked site [cracked.example.net]'),
        ], [(e.eventType, e.data) for e in events])
        self.assertEqual([], h.errors)

    def test_handleEvent_malware_and_abuse_domain_is_malicious(self):
        with self.harness() as h:
            events = h.run('INTERNET_NAME', 'phish.example.net')
        text = 'SURBL - MW - Malware, ABUSE - Spam and abuse [phish.example.net]'
        self.assertEqual([
            ('BLACKLISTED_INTERNET_NAME', text),
            ('MALICIOUS_INTERNET_NAME', text),
        ], [(e.eventType, e.data) for e in events])
        # The test point is checked once before the first lookup.
        self.assertEqual(['test.surbl.org.multi.surbl.org', 'phish.example.net.multi.surbl.org'], looked_up(h))

    def test_handleEvent_disposable_email_domain_is_blacklisted_not_malicious(self):
        with self.harness() as h:
            events = h.run('CO_HOSTED_SITE', 'mailinator.example.net')
        self.assertEqual([
            ('BLACKLISTED_COHOST', 'SURBL - DM - Disposable email domain [mailinator.example.net]'),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_ip_test_point(self):
        with self.harness() as h:
            events = h.run('IP_ADDRESS', '127.0.0.2')
        self.assertEqual([
            ('BLACKLISTED_IPADDR', f'SURBL - {ALL_LISTS} [127.0.0.2]'),
            ('MALICIOUS_IPADDR', f'SURBL - {ALL_LISTS} [127.0.0.2]'),
        ], [(e.eventType, e.data) for e in events])
        self.assertEqual('2.0.0.127.multi.surbl.org', looked_up(h)[-1])

    def test_handleEvent_not_listed_emits_nothing(self):
        with self.harness() as h:
            events = h.run('INTERNET_NAME', 'example.com')
            events += h.run('IP_ADDRESS', '127.0.0.1')
        self.assertEqual([], events)
        self.assertFalse(h.module.errorState)
        self.assertEqual([], h.errors)

    def test_handleEvent_resolver_without_surbl_answers_sets_errorState(self):
        # Cloudflare's resolver answers SERVFAIL for multi.surbl.org.
        with self.harness(answers={}) as h:
            events = h.run('INTERNET_NAME', 'phish.example.net')
            h.run('INTERNET_NAME', 'mailinator.example.net')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertIn('test point', h.errors[0])
        self.assertEqual(['test.surbl.org.multi.surbl.org'], looked_up(h))

    def test_handleEvent_blocked_answer_sets_errorState(self):
        with self.harness() as h:
            events = h.run('AFFILIATE_INTERNET_NAME', 'blocked.example.net')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(['SURBL rejected lookup request.'], h.errors)

    def test_handleEvent_affiliates_disabled(self):
        with self.harness(opts={'checkaffiliates': False}) as h:
            events = h.run('AFFILIATE_INTERNET_NAME', 'phish.example.net')
        self.assertEqual([], events)
        self.assertEqual([], looked_up(h))
