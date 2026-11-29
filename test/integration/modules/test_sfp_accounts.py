# Offline end-to-end run of sfp_accounts through its event chain, with the network replaced by the captured
# responses in test/unit/modules/fixtures/sfp_accounts/ (see the header of test/unit/modules/test_sfp_accounts.py
# for where and when they were captured).
import re
import unittest


from modules.sfp_accounts import STATE_CACHE_KEY, WMN_CACHE_KEY, WMN_URL, sfp_accounts
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', '// ===END ICANN DOMAINS===']
MANIFEST = fixture_json('sfp_accounts/manifest.json')['responses']


class TestModuleIntegrationaccounts(unittest.TestCase):

    def scan(self, h, seeds):
        """Deliver events the way the scanner does, including the module's own events back to itself."""
        queue = [h.event(t, d) for t, d in seeds]
        while queue:
            evt = queue.pop(0)
            if evt.eventType not in h.module.watchedEvents():
                continue
            before = len(h.events)
            h.module.handleEvent(evt)
            queue.extend(h.events[before:])

    def route_captures(self, h):
        for row in MANIFEST:
            if not row['file'].startswith('extra/'):
                continue
            realurl = row['realurl'] if row['realurl'] != row['url'] else None
            h.route('^' + re.escape(row['url']) + '$', text=fixture_text(f"sfp_accounts/{row['file']}"),
                    code=int(row['http_code']), headers=row['headers'], realurl=realurl)

    def test_handleEvent(self):
        opts = {**self.default_options, '_internettlds': TLDS, '_maxthreads': 8}
        with ModuleHarness(sfp_accounts, self.default_options, opts=opts,
                           target_value='donanimhaber.com', target_type='INTERNET_NAME') as h:
            h.route('^' + re.escape(WMN_URL) + '$', text=fixture_text('sfp_accounts/wmn-data.json'))
            self.route_captures(h)

            self.scan(h, [
                ('EMAILADDR', 'powerstorm@donanimhaber.com'),
                ('DOMAIN_NAME', 'onedio.com'),
                ('DOMAIN_NAME', 'bionluk.com'),
                ('HUMAN_NAME', 'John'),
            ])

            self.assertEqual(['powerstorm', 'onedio', 'bionluk'], h.data('USERNAME'))
            self.assertEqual(sorted([
                'DonanımHaber Forum (Category: tech)\n<SFURL>https://forum.donanimhaber.com/profil/powerstorm</SFURL>',
                'Onedio (Category: social)\n<SFURL>https://onedio.com/profil/onedio</SFURL>',
                'Bionluk (Category: business)\n<SFURL>https://bionluk.com/bionluk</SFURL>',
            ]), sorted(h.data('ACCOUNT_EXTERNAL_OWNED')))
            self.assertEqual([], h.emitted('SIMILAR_ACCOUNT_EXTERNAL'))
            for evt in h.emitted('ACCOUNT_EXTERNAL_OWNED'):
                self.assertEqual('USERNAME', evt.sourceEvent.eventType)

            # The list was fetched once and cached, the trust check ran once.
            self.assertEqual(1, h.urls().count(WMN_URL))
            self.assertIn(WMN_CACHE_KEY, h.cache)
            self.assertEqual(1, len([k for k in h.cache if k.startswith(STATE_CACHE_KEY)]))
            self.assertFalse(h.module.errorState)
            # No site was asked about the stand-alone first name.
            self.assertFalse([u for u in h.urls() if re.search(r'[/=@]john\b', u, re.I)])
