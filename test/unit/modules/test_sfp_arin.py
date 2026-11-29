# Fixtures (test/unit/modules/fixtures/sfp_arin/), captured from Whois-RWS on 2026-11-29
# with "Accept: application/json":
#   pocs_domain_google.com.json  https://whois.arin.net/rest/pocs;domain=@google.com, trimmed to the
#                                two role POCs ZG39-ARIN and GCABU-ARIN; the staff entries were replaced
#                                by one placeholder person POC, "Doe, Jane" (DOEJA-ARIN), and a placeholder
#                                role POC with a comma in its name, "Example, Inc." (EXAMP1-ARIN)
#   pocs_name_single.json        the same envelope with a single pocRef object (not a list), the way
#                                Whois-RWS renders a one-result search; placeholder person
#   poc_ZG39-ARIN.json           https://whois.arin.net/rest/poc/ZG39-ARIN (Google LLC role account)
#   poc_DOEJA-ARIN_placeholder.json  ZG39-ARIN's record turned into a person POC (isRoleAccount N,
#                                firstName/lastName) with placeholder name, e-mail and phone
#   not_found.html               the HTML 404 page Whois-RWS returns for a search with no matches
import json
import unittest

from modules.sfp_arin import sfp_arin
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

RWS = r'^https://whois\.arin\.net/rest/'


class TestModuleArin(unittest.TestCase):

    def test_opts(self):
        module = sfp_arin()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_arin()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_arin()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_arin()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target='google.com'):
        return ModuleHarness(sfp_arin, self.default_options, opts=self.default_options,
                             target_value=target, target_type='INTERNET_NAME')

    def test_handleEvent_domain_reports_person_names_and_fetches_every_contact(self):
        with self.harness() as h:
            h.route(RWS + r'pocs;domain=@google\.com$', json=fixture_json('sfp_arin/pocs_domain_google.com.json'))
            h.route(RWS + r'poc/DOEJA-ARIN$', json=fixture_json('sfp_arin/poc_DOEJA-ARIN_placeholder.json'))
            h.route(RWS + r'poc/(ZG39|EXAMP1)-ARIN$', json=fixture_json('sfp_arin/poc_ZG39-ARIN.json'))
            h.route(RWS + r'poc/', text=fixture_text('sfp_arin/not_found.html'), code=404)

            h.run('DOMAIN_NAME', 'google.com')

            # Only the person POC is a human name; "Google LLC", "GC Abuse" and
            # "Example, Inc." are role accounts.
            self.assertEqual(['Jane Doe'], h.data('HUMAN_NAME'))
            self.assertEqual([
                'https://whois.arin.net/rest/pocs;domain=@google.com',
                'https://whois.arin.net/rest/poc/DOEJA-ARIN',
                'https://whois.arin.net/rest/poc/ZG39-ARIN',
                'https://whois.arin.net/rest/poc/GCABU-ARIN',
                'https://whois.arin.net/rest/poc/EXAMP1-ARIN',
            ], h.urls())
            self.assertTrue(all(r['headers'] == {'Accept': 'application/json'} for r in h.requests))

            # The search result and the three contact records that exist
            raw = [json.loads(d) for d in h.data('RAW_RIR_DATA')]
            self.assertEqual(4, len(raw))
            self.assertEqual('GCABU-ARIN', raw[0]['pocs']['pocRef'][2]['@handle'])
            self.assertEqual('jane.doe@example.com', raw[1]['poc']['emails']['email']['$'])
            self.assertEqual('arin-contact@google.com', raw[2]['poc']['emails']['email']['$'])
            self.assertTrue(all(e.sourceEvent.eventType == 'DOMAIN_NAME' for e in h.emitted()))

    def test_handleEvent_domain_reports_a_person_with_several_handles_once(self):
        # Live searches list one person under many handles (pocs;domain=@google.com
        # had 47 refs for 18 names on 2026-11-29); every record is still fetched.
        search = fixture_json('sfp_arin/pocs_domain_google.com.json')
        search['pocs']['pocRef'].insert(1, {
            '@handle': 'DOEJA2-ARIN', '@name': 'Doe, Jane', '$': 'https://whois.arin.net/rest/poc/DOEJA2-ARIN'})
        with self.harness() as h:
            h.route(RWS + r'pocs;domain=@google\.com$', json=search)
            h.route(RWS + r'poc/DOEJA2?-ARIN$', json=fixture_json('sfp_arin/poc_DOEJA-ARIN_placeholder.json'))
            h.route(RWS + r'poc/', text=fixture_text('sfp_arin/not_found.html'), code=404)

            h.run('DOMAIN_NAME', 'google.com')

            self.assertEqual(['Jane Doe'], h.data('HUMAN_NAME'))
            self.assertEqual(1, h.urls().count('https://whois.arin.net/rest/poc/DOEJA2-ARIN'))
            self.assertEqual(3, len(h.data('RAW_RIR_DATA')))

    def test_handleEvent_domain_falls_back_to_reference_name_without_record(self):
        with self.harness() as h:
            h.route(RWS + r'pocs;domain=', json=fixture_json('sfp_arin/pocs_domain_google.com.json'))
            h.route(RWS + r'poc/', text=fixture_text('sfp_arin/not_found.html'), code=404)

            h.run('DOMAIN_NAME', 'google.com')

            # "Doe, Jane" reads as a person; "Example, Inc." is recognised as a company
            self.assertEqual(['Jane Doe'], h.data('HUMAN_NAME'))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_handleEvent_human_name_searches_by_first_and_last_name(self):
        with self.harness() as h:
            h.route(RWS + r'pocs;first=Jane;last=Doe$', json=fixture_json('sfp_arin/pocs_name_single.json'))
            h.route(RWS + r'poc/DOEJA-ARIN$', json=fixture_json('sfp_arin/poc_ZG39-ARIN.json'))

            h.run('HUMAN_NAME', 'Jane Doe')

            self.assertEqual([], h.unmatched)
            self.assertEqual([], h.data('HUMAN_NAME'))
            self.assertEqual(2, len(h.data('RAW_RIR_DATA')))

    def test_handleEvent_surname_first_name_is_swapped_and_quoted(self):
        with self.harness() as h:
            h.route(RWS, text=fixture_text('sfp_arin/not_found.html'), code=404)

            h.run('HUMAN_NAME', 'Doe, Mary Ann')

            self.assertEqual(['https://whois.arin.net/rest/pocs;first=Mary%20Ann;last=Doe'], h.urls())
            self.assertEqual([], h.emitted())

    def test_handleEvent_own_human_names_are_not_searched_again(self):
        with self.harness() as h:
            h.module.__name__ = 'sfp_arin'
            own = h.event('HUMAN_NAME', 'Jane Doe', module='sfp_arin')
            h.module.handleEvent(own)
            self.assertEqual([], h.requests)

    def test_handleEvent_no_match_404_page_emits_nothing(self):
        with self.harness() as h:
            h.route(RWS, text=fixture_text('sfp_arin/not_found.html'), code=404)

            h.run('DOMAIN_NAME', 'spiderfoot.net')

            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.emitted())

    def test_handleEvent_malformed_json_and_single_word_name_emit_nothing(self):
        with self.harness() as h:
            h.route(RWS + r'pocs;domain=', text='{"pocs": ')

            h.run('DOMAIN_NAME', 'google.com')
            h.run('HUMAN_NAME', 'Cher')

            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.emitted())

    def test_handleEvent_contacts_shared_by_searches_are_fetched_once(self):
        with self.harness() as h:
            h.route(RWS + r'pocs;domain=', json=fixture_json('sfp_arin/pocs_domain_google.com.json'))
            h.route(RWS + r'pocs;first=', json=fixture_json('sfp_arin/pocs_name_single.json'))
            h.route(RWS + r'poc/', json=fixture_json('sfp_arin/poc_ZG39-ARIN.json'))

            h.run('DOMAIN_NAME', 'google.com')
            h.run('HUMAN_NAME', 'Jane Doe', source=h.event('DOMAIN_NAME', 'google.com'))

            self.assertEqual(1, h.urls().count('https://whois.arin.net/rest/poc/DOEJA-ARIN'))
