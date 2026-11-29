# Fixtures, real GitHub REST API responses captured 2026-11-29 and trimmed to the fields the module reads:
#   fixtures/sfp_github/search_repositories_spiderfoot.json: https://api.github.com/search/repositories?q=spiderfoot&per_page=100
#       (three of the 100 items: two repos named "spiderfoot", one of them with a null description, and spiderfoot-neo4j)
#   fixtures/sfp_github/search_users_parrotsec.json: https://api.github.com/search/users?q=parrotsec (two of the items)
#   fixtures/sfp_github/repos_parrotsec.json: https://api.github.com/users/ParrotSec/repos?per_page=100 (three repos)
#   fixtures/sfp_github/user_github.json: https://api.github.com/users/github
#   fixtures/sfp_github/rate_limited.json: the HTTP 403 body of an unauthenticated search over the limit (client IP replaced)
import time
import unittest
from unittest import mock

from modules.sfp_github import sfp_github
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', '// ===END ICANN DOMAINS===']
SEARCH_REPOS = r'api\.github\.com/search/repositories\?'
SEARCH_USERS = r'api\.github\.com/search/users\?'


class TestModuleGithub(unittest.TestCase):

    def test_opts(self):
        module = sfp_github()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_github()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_github()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_github()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_social_media_not_github_profile_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_github()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_github)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'SOCIAL_MEDIA'
        event_data = 'Not GitHub: example_username'
        event_module = 'example module'
        source_event = evt

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def harness(self, **opts):
        base = {**self.default_options, '_internettlds': TLDS}
        return ModuleHarness(sfp_github, self.default_options, opts={**base, **opts},
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_handleEvent_domain_name_reports_repos_named_after_keyword(self):
        with self.harness() as h:
            h.route(SEARCH_REPOS, json=fixture_json('sfp_github/search_repositories_spiderfoot.json'))
            h.route(SEARCH_USERS, json={'total_count': 0, 'incomplete_results': False, 'items': []})
            h.run('DOMAIN_NAME', 'spiderfoot.net')

            self.assertEqual('https://api.github.com/search/repositories?q=spiderfoot&per_page=100', h.urls()[0])
            self.assertEqual('application/vnd.github+json', h.requests[0]['headers']['Accept'])
            self.assertNotIn('Authorization', h.requests[0]['headers'])
            self.assertEqual({'PUBLIC_CODE_REPO'}, h.types())
            self.assertEqual([
                "Name: spiderfoot\nURL: https://github.com/smicallef/spiderfoot\n"
                "Description: SpiderFoot automates OSINT for threat intelligence and mapping your attack surface.",
                # A null description no longer hides the repository
                "Name: spiderfoot\nURL: https://github.com/ParrotSec/spiderfoot\nDescription: ",
            ], h.data('PUBLIC_CODE_REPO'))

    def test_handleEvent_namesonly_disabled_reports_all_search_hits(self):
        with self.harness(namesonly=False) as h:
            h.route(SEARCH_REPOS, json=fixture_json('sfp_github/search_repositories_spiderfoot.json'))
            h.route(SEARCH_USERS, json={'total_count': 0, 'incomplete_results': False, 'items': []})
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(3, len(h.data('PUBLIC_CODE_REPO')))

    def test_handleEvent_username_reports_repos_of_matching_account_only(self):
        with self.harness(namesonly=False) as h:
            h.route(SEARCH_REPOS, json={'total_count': 0, 'incomplete_results': False, 'items': []})
            h.route(SEARCH_USERS, json=fixture_json('sfp_github/search_users_parrotsec.json'))
            h.route(r'api\.github\.com/users/ParrotSec/repos\?per_page=100$', json=fixture_json('sfp_github/repos_parrotsec.json'))
            h.run('USERNAME', 'parrotsec')

            # ParrotSec-CN is a different account; its repositories are not fetched
            self.assertEqual([
                'https://api.github.com/search/repositories?q=parrotsec&per_page=100',
                'https://api.github.com/search/users?q=parrotsec',
                'https://api.github.com/users/ParrotSec/repos?per_page=100',
            ], h.urls())
            self.assertEqual([
                "Name: .github\nURL: https://github.com/ParrotSec/.github\nDescription: Public profile and community information for ParrotOS",
                "Name: airgeddon\nURL: https://github.com/ParrotSec/airgeddon\nDescription: ",
                "Name: anonsurf\nURL: https://github.com/ParrotSec/anonsurf\nDescription: parrot anonymous mode",
            ], h.data('PUBLIC_CODE_REPO'))

    def test_handleEvent_repo_found_twice_is_reported_once(self):
        repos = fixture_json('sfp_github/repos_parrotsec.json')
        search = {'total_count': 1, 'incomplete_results': False, 'items': [repos[2]]}
        with self.harness() as h:
            h.route(SEARCH_REPOS, json=search)
            h.route(SEARCH_USERS, json=fixture_json('sfp_github/search_users_parrotsec.json'))
            h.route(r'api\.github\.com/users/[^/]+/repos', json=repos)
            h.run('USERNAME', 'anonsurf')
            self.assertEqual(["Name: anonsurf\nURL: https://github.com/ParrotSec/anonsurf\nDescription: parrot anonymous mode"],
                             h.data('PUBLIC_CODE_REPO'))

    def test_handleEvent_social_media_profile_reports_location(self):
        with self.harness() as h:
            h.route(r'api\.github\.com/users/github$', json=fixture_json('sfp_github/user_github.json'))
            h.run('SOCIAL_MEDIA', 'Github: <SFURL>https://github.com/github</SFURL>')

            self.assertEqual(['https://api.github.com/users/github'], h.urls())
            self.assertEqual(['United States of America'], h.data('GEOINFO'))
            # "GitHub" is an organisation, not a person's name
            self.assertEqual([], h.data('RAW_RIR_DATA'))

    def test_handleEvent_social_media_repo_url_uses_owner_and_reports_name(self):
        profile = fixture_json('sfp_github/user_github.json')
        profile.update({'type': 'User', 'name': 'Octo Cat', 'location': None})
        with self.harness() as h:
            h.route(r'api\.github\.com/users/github$', json=profile)
            # sfp_social reports repository URLs; keybase reports the network in lower case
            h.run('SOCIAL_MEDIA', 'github: <SFURL>https://github.com/github/docs</SFURL>')

            self.assertEqual(['https://api.github.com/users/github'], h.urls())
            self.assertEqual(['Possible full name: Octo Cat'], h.data('RAW_RIR_DATA'))
            self.assertEqual([], h.data('GEOINFO'))

    def rate_limit_headers(self, reset_in):
        # Headers of a real unauthenticated search over the limit (captured 2026-11-29)
        return {'X-RateLimit-Limit': '10', 'X-RateLimit-Remaining': '0', 'X-RateLimit-Used': '10',
                'X-RateLimit-Resource': 'search', 'X-RateLimit-Reset': str(int(time.time()) + reset_in)}

    def test_handleEvent_rate_limited_search_stops_the_event(self):
        with self.harness() as h, mock.patch('modules.sfp_github.time.sleep') as sleep:
            h.route(r'api\.github\.com/search/', json=fixture_json('sfp_github/rate_limited.json'), code=403,
                    headers=self.rate_limit_headers(3600))
            self.assertEqual([], h.run('USERNAME', 'spiderfoot'))
            # The user search would be refused too, so it is not attempted
            self.assertEqual(1, len(h.requests))
            sleep.assert_not_called()
            self.assertFalse(h.module.errorState)
            # The next event tries again
            h.run('USERNAME', 'other')
            self.assertEqual(2, len(h.requests))

    def test_handleEvent_rate_limit_resetting_soon_is_retried_once(self):
        with self.harness() as h, mock.patch('modules.sfp_github.time.sleep') as sleep:
            h.route(SEARCH_REPOS, json=fixture_json('sfp_github/rate_limited.json'), code=403,
                    headers=self.rate_limit_headers(10), times=1)
            h.route(SEARCH_REPOS, json=fixture_json('sfp_github/search_repositories_spiderfoot.json'))
            h.route(SEARCH_USERS, json={'total_count': 0, 'incomplete_results': False, 'items': []})
            h.run('USERNAME', 'spiderfoot')

            sleep.assert_called_once()
            self.assertTrue(1 <= sleep.call_args[0][0] <= 12)
            self.assertEqual(3, len(h.requests))
            self.assertEqual(2, len(h.data('PUBLIC_CODE_REPO')))

    def test_handleEvent_retry_after_header_is_honoured(self):
        with self.harness() as h, mock.patch('modules.sfp_github.time.sleep') as sleep:
            h.route(SEARCH_REPOS, json={'message': 'You have exceeded a secondary rate limit.'}, code=403,
                    headers={'Retry-After': '30'})
            h.run('USERNAME', 'spiderfoot')
            # Retried once after the advertised delay, then the event is given up
            sleep.assert_called_once_with(30)
            self.assertEqual(2, len(h.requests))
            self.assertTrue(h.module.rateLimited)

    def test_handleEvent_forbidden_without_rate_limit_continues(self):
        with self.harness() as h, mock.patch('modules.sfp_github.time.sleep') as sleep:
            h.route(SEARCH_REPOS, json={'message': 'Forbidden'}, code=403)
            h.route(SEARCH_USERS, json={'total_count': 0, 'incomplete_results': False, 'items': []})
            h.run('USERNAME', 'spiderfoot')
            sleep.assert_not_called()
            self.assertEqual(2, len(h.requests))
            self.assertFalse(h.module.rateLimited)

    def test_handleEvent_social_media_profile_is_looked_up_once_per_owner(self):
        with self.harness() as h:
            h.route(r'api\.github\.com/users/github$', json=fixture_json('sfp_github/user_github.json'))
            h.run('SOCIAL_MEDIA', 'Github: <SFURL>https://github.com/github/docs</SFURL>')
            h.run('SOCIAL_MEDIA', 'Github: <SFURL>https://github.com/GitHub/linguist</SFURL>')
            self.assertEqual(['https://api.github.com/users/github'], h.urls())
            self.assertEqual(['United States of America'], h.data('GEOINFO'))

    def test_handleEvent_malformed_json_emits_nothing(self):
        with self.harness() as h:
            h.route(r'api\.github\.com/', text='{"items": [')
            self.assertEqual([], h.run('USERNAME', 'spiderfoot'))

    def test_handleEvent_unknown_profile_emits_nothing(self):
        with self.harness() as h:
            h.route(r'api\.github\.com/users/', json={'message': 'Not Found', 'status': '404'}, code=404)
            self.assertEqual([], h.run('SOCIAL_MEDIA', 'Github: <SFURL>https://github.com/no-such-user-sf</SFURL>'))

    def test_handleEvent_api_key_is_sent_and_rejected_key_sets_errorState(self):
        with self.harness(api_key='github_pat_x') as h:
            h.route(r'api\.github\.com/', json={'message': 'Bad credentials', 'status': '401'}, code=401)
            h.run('USERNAME', 'spiderfoot')
            self.assertEqual('Bearer github_pat_x', h.requests[0]['headers']['Authorization'])
            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
            h.run('USERNAME', 'other')
            self.assertEqual(1, len(h.requests))
