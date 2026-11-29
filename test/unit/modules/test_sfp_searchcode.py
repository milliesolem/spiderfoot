# Fixtures (test/unit/modules/fixtures/sfp_searchcode/), captured 2026-11-29 from
# POST https://api.searchcode.com/api/v1/code_search?client=spiderfoot:
#   search_smicallef_spiderfoot.json  repository https://github.com/smicallef/spiderfoot, query "spiderfoot.net",
#                                     snippet_mode grep; trimmed to 4 of 63 file results
#   repo_not_found.json               the HTTP 404 reply for a repository that does not exist
import json
import unittest
from unittest import mock

from modules.sfp_searchcode import sfp_searchcode
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, response


class TestModuleCodesearch(unittest.TestCase):

    def test_opts(self):
        module = sfp_searchcode()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_searchcode()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_searchcode()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_searchcode()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        patcher = mock.patch('modules.sfp_searchcode.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_searchcode, self.default_options, opts=dict(self.default_options, **opts),
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    REPO_EVENT = ("Name: spiderfoot\nURL: https://github.com/smicallef/spiderfoot\n"
                  "Description: SpiderFoot automates OSINT for threat intelligence and mapping your attack surface.")

    def test_target_mentions_in_repo_become_events(self):
        with self.harness() as h:
            h.route(r'^https://api\.searchcode\.com/api/v1/code_search\?client=spiderfoot$', method='POST',
                    json=fixture_json('sfp_searchcode/search_smicallef_spiderfoot.json'), times=1)
            h.route(r'code_search', json={'repository': 'https://github.com/smicallef/spiderfoot', 'results': [], 'has_more': False})
            h.dns_answer('A', 'www.spiderfoot.net', ['104.21.0.1'])
            events = h.run('PUBLIC_CODE_REPO', self.REPO_EVENT)

            self.assertEqual(['support@spiderfoot.net'], h.data('EMAILADDR_GENERIC'))
            self.assertEqual(['firstname.lastname@spiderfoot.net'], h.data('EMAILADDR'))
            self.assertEqual([
                'https://www.spiderfoot.net/r.php',
                'https://www.spiderfoot.net/',
                'https://www.spiderfoot.net/documentation/',
            ], h.data('LINKED_URL_INTERNAL'))
            self.assertEqual(['www.spiderfoot.net'], h.data('INTERNET_NAME'))
            # Dockerfile, HEADER.tmpl, test_sfp_email.py, test_sfp_errors.py
            raw = [json.loads(d) for d in h.data('RAW_RIR_DATA')]
            self.assertEqual(['Dockerfile', 'spiderfoot/templates/HEADER.tmpl', 'test/unit/modules/test_sfp_email.py',
                              'test/unit/modules/test_sfp_errors.py'], [r['file'] for r in raw])
            self.assertEqual('https://github.com/smicallef/spiderfoot', raw[0]['repository'])
            self.assertTrue(all(e.sourceEvent.eventType == 'PUBLIC_CODE_REPO' for e in events))

            body = json.loads(h.requests[0]['postData'])
            self.assertEqual({'repository': 'https://github.com/smicallef/spiderfoot', 'query': '"spiderfoot.net"',
                              'snippet_mode': 'grep', 'context_lines': 0, 'max_results': 100,
                              'max_matches_per_file': 50, 'offset': 0}, body)
            # The live reply says has_more (it counts matching lines, 223, against files returned),
            # but a page shorter than max_results is the last one, so no second request is made.
            self.assertEqual(1, len(h.requests))

    @staticmethod
    def full_page(start):
        """A code_search page with max_results (100) file results."""
        return {'repository': 'https://github.com/smicallef/spiderfoot', 'has_more': True,
                'results': [{'file': f'docs/page{start + i}.md',
                             'matches': [{'line': 1, 'content': f'https://www.spiderfoot.net/p{start + i}/'}]}
                            for i in range(100)]}

    def test_full_pages_are_followed_by_offset(self):
        with self.harness() as h:
            h.route(r'code_search', json=self.full_page(0), times=1)
            h.route(r'code_search', json={'repository': 'https://github.com/smicallef/spiderfoot', 'has_more': True,
                                          'results': [{'file': 'last.md', 'matches': [{'line': 3, 'content': 'mailto:dev@spiderfoot.net'}]}]},
                    times=1)
            h.dns_answer('A', 'www.spiderfoot.net', ['104.21.0.1'])
            h.run('PUBLIC_CODE_REPO', self.REPO_EVENT)
            self.assertEqual([0, 100], [json.loads(r['postData'])['offset'] for r in h.requests])
            self.assertEqual(100, len(h.data('LINKED_URL_INTERNAL')))
            self.assertEqual(['dev@spiderfoot.net'], h.data('EMAILADDR'))
            self.assertEqual(101, len(h.data('RAW_RIR_DATA')))

    def test_max_pages_limits_paging(self):
        with self.harness(max_pages=2) as h:
            h.route(r'code_search', resp=lambda url, kwargs: response(
                json_body=self.full_page(json.loads(kwargs['postData'])['offset'])))
            h.run('PUBLIC_CODE_REPO', self.REPO_EVENT)
            self.assertEqual([0, 100], [json.loads(r['postData'])['offset'] for r in h.requests])

    def test_repo_urls_are_normalised(self):
        self.assertEqual('https://github.com/smicallef/spiderfoot',
                         sfp_searchcode.repoUrl('smicallef/spiderfoot\n<SFURL>https://github.com/smicallef/spiderfoot.git</SFURL>'))
        self.assertEqual('https://gitlab.com/group/project', sfp_searchcode.repoUrl('URL: https://gitlab.com/group/project/-/tree/main'))
        self.assertIsNone(sfp_searchcode.repoUrl('Name: x\nURL: https://example.com/a/b'))

    def test_unknown_repo_is_skipped_without_errorState(self):
        with self.harness() as h:
            h.route(r'code_search', json=fixture_json('sfp_searchcode/repo_not_found.json'), code=404)
            self.assertEqual([], h.run('PUBLIC_CODE_REPO', 'URL: https://github.com/qzxv-nonexistent-sf/none'))
            self.assertFalse(h.module.errorState)

    def test_rate_limit_sets_errorState(self):
        with self.harness() as h:
            h.route(r'code_search', json={'error': {'code': 'rate_limited', 'message': 'Too many requests'}}, code=429)
            self.assertEqual([], h.run('PUBLIC_CODE_REPO', self.REPO_EVENT))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('PUBLIC_CODE_REPO', 'URL: https://github.com/other/repo'))
            self.assertEqual(1, len(h.requests))

    def test_event_without_repo_url_is_ignored(self):
        with self.harness() as h:
            self.assertEqual([], h.run('PUBLIC_CODE_REPO', 'Name: something\nDescription: no url'))
            self.assertEqual([], h.requests)

    def test_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(r'code_search', text='{"results": [', code=200)
            self.assertEqual([], h.run('PUBLIC_CODE_REPO', self.REPO_EVENT))

    def test_same_repo_is_searched_once(self):
        with self.harness(max_pages=1) as h:
            h.route(r'code_search', json={'results': [], 'has_more': False})
            h.run('PUBLIC_CODE_REPO', self.REPO_EVENT)
            h.run('PUBLIC_CODE_REPO', 'smicallef/spiderfoot\n<SFURL>https://github.com/smicallef/spiderfoot</SFURL>')
            self.assertEqual(1, len(h.requests))
