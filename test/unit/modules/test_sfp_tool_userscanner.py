"""Offline tests for sfp_tool_userscanner.

The tool is never run: subprocess.run is patched and the fake writes a real
captured user-scanner JSON report to the path given with -o.

Fixtures in fixtures/sfp_tool_userscanner/ are real user-scanner 1.5.2.6
(git 65af5fc) outputs, run with a private USER_SCANNER_CONFIG, stdin
/dev/null, -t 15 -C 4 --no-nsfw, against brand or official accounts only:

  github.json            2026-11-29 05:57 UTC  --username=github -m github,youtube,twitch,x,tiktok,discord
                         (YouTube bio cut to its first paragraph, TikTok avatar query string removed)
  telegram.json          2026-11-29 05:57 UTC  --username=telegram -m telegram (official channel)
  roblox.json            2026-11-29 05:57 UTC  --username=Roblox -m roblox (official account, uid 1)
  lichess.json           2026-11-29 05:57 UTC  --username=lichess -m lichess (official account)
  discourse_system.json  2026-11-29 05:57 UTC  --username=system -m blizzhackers,pardus (Discourse's built-in user)
  notfound.json          2026-11-29 05:57 UTC  --username=sfzq7x9k2vtq8m over 10 modules (random, nonexistent)
  email_example.json     2026-11-29 06:04 UTC  --email=nobody@example.com -m gravatar,x,chess_com,ravelry (RFC 2606)
  nodejs.json            2026-11-29 06:54 UTC  --username=nodejs -m github,gitlab,keybase (GitLab row dropped:
                         that account names a private individual)
  chesscom.json          2026-11-29 06:54 UTC  --username=chesscom -m chess_com (Chess.com staff account)
  zalando.json           2026-11-29 06:55 UTC  --username=zalando -m github (Zalando SE org)
  signup_softpage.json   2026-11-29 07:32 UTC  --username=signup over the 50 vetted modules, only the
                         Vk and Pinterest rows kept (both soft pages: no profile data, checked by hand)
  unknown_module.stdout.txt  stdout of --username=github -m notarealmodule (rc=1), 2026-11-29 06:07 UTC
"""

import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock


from modules.sfp_tool_userscanner import EMAIL_ALLOW, TIER_A, TIER_B, USER_BLOCK, sfp_tool_userscanner
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

FORBIDDEN_FLAGS = ('--allow-loud', '--hudson', '--hudson-scan', '--cross-scan', '-c', '--category',
                   '--email-domains', '-p', '-U', '--update', '-uf', '-ef')


def tool_dir():
    """A temporary 'user-scanner' executable that must never actually run."""
    d = tempfile.TemporaryDirectory()
    exe = Path(d.name, 'bin', 'user-scanner')
    exe.parent.mkdir()
    exe.write_text("#!/nonexistent/python\nraise SystemExit('not for running')\n")
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return d, str(exe)


def respond(fixture=None, rc=0, stdout='', stderr='', text=None, raises=None):
    return {'fixture': fixture, 'rc': rc, 'stdout': stdout, 'stderr': stderr, 'text': text, 'raises': raises}


class FakeRun:
    """Stands in for subprocess.run; records each call and what the tool would have seen."""

    def __init__(self, *responses, probe=None):
        self.responses = list(responses)
        self.probe = probe
        self.calls = []
        self.probes = []

    def __call__(self, argv, **kwargs):
        if argv[1:3] == ['-I', '-c']:
            self.probes.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0 if self.probe else 1, stdout=(self.probe or '') + "\n", stderr='')
        env = kwargs.get('env') or {}
        call = {'argv': list(argv), 'kwargs': kwargs, 'env': env}
        if env.get('USER_SCANNER_CONFIG'):
            call['config'] = json.loads(Path(env['USER_SCANNER_CONFIG']).read_text())
        if '-P' in argv:
            call['proxies'] = Path(argv[argv.index('-P') + 1]).read_text()
        self.calls.append(call)
        r = self.responses.pop(0) if self.responses else respond('notfound.json')
        if r['raises'] is not None:
            raise r['raises']
        out = argv[argv.index('-o') + 1]
        if r['fixture']:
            Path(out).write_text(fixture_text(f"sfp_tool_userscanner/{r['fixture']}"), encoding='utf-8')
        elif r['text'] is not None:
            Path(out).write_text(r['text'], encoding='utf-8')
        return subprocess.CompletedProcess(argv, r['rc'], stdout=r['stdout'], stderr=r['stderr'])

    def modules(self, i=0):
        argv = self.calls[i]['argv']
        return argv[argv.index('-m') + 1].split(',')


class TestModuleToolUserscanner(unittest.TestCase):

    def setUp(self):
        self._dir, self.exe = tool_dir()
        self.addCleanup(self._dir.cleanup)

    def opts(self, **kw):
        base = {
            'userscanner_path': self.exe,
            'verify_transport': False,
            '_genericusers': self.default_options['_genericusers'],
            '_socks1type': '',
        }
        base.update(kw)
        return base

    def harness(self, target='github', target_type='USERNAME', **kw):
        return ModuleHarness(sfp_tool_userscanner, self.default_options, opts=self.opts(**kw),
                             target_value=target, target_type=target_type)

    def run_with(self, h, fake, event_type, data):
        with mock.patch('modules.sfp_tool_userscanner.subprocess.run', side_effect=fake) as run:
            events = h.run(event_type, data)
        return events, run

    # ---- meta ----

    def test_opts_match_optdescs(self):
        module = sfp_tool_userscanner()
        self.assertEqual(set(module.opts), set(module.optdescs))
        self.assertFalse([o for o in module.opts if 'api_key' in o])
        self.assertIn('tool', module.meta['flags'])
        self.assertEqual(['USERNAME', 'EMAILADDR'], module.watchedEvents())
        self.assertNotIn('USERNAME', module.producedEvents())

    def test_vetted_lists_do_not_overlap_blocklists(self):
        self.assertEqual(49, len(TIER_A))
        # riot_id needs "Name#Tag", which acceptUsername never lets through: it could only error.
        self.assertNotIn('riot_id', TIER_A)
        self.assertFalse(set(TIER_A) & USER_BLOCK)
        self.assertFalse(set(TIER_A) & set(TIER_B))
        for loud in ('ravelry', 'anilist', 'facebook', 'mastodon', 'flickr', 'instagram', 'spotify'):
            self.assertNotIn(loud, EMAIL_ALLOW)

    def test_setup_spawns_no_process(self):
        with mock.patch('modules.sfp_tool_userscanner.subprocess.run') as run:
            with self.harness():
                pass
        run.assert_not_called()

    # ---- positive mapping from real captures ----

    def test_github_brand_accounts(self):
        with self.harness(batch_size=100, username_details=True) as h:
            fake = FakeRun(respond('github.json'))
            self.run_with(h, fake, 'USERNAME', 'github')

            self.assertEqual([
                # Sites other modules also check are reported as sfp_accounts does (see its docstring).
                "GitHub (Category: coding)\n<SFURL>https://github.com/github</SFURL>",
                "YouTube (Category: video)\n<SFURL>https://www.youtube.com/@github</SFURL>",
                "TikTok (Category: social)\n<SFURL>https://www.tiktok.com/@github</SFURL>",
            ], h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(["United States of America"], h.data('GEOINFO'))
            self.assertEqual(["https://github.com/about"], h.data('LINKED_URL_EXTERNAL'))
            self.assertEqual(["YouTube: <SFURL>https://www.youtube.com/channel/UC7c3Kb6jYCRj4JOHHZTxKsQ</SFURL>"],
                             h.data('SOCIAL_MEDIA'))
            self.assertEqual([
                "GitHub profile github: How people build software.",
                "YouTube profile github: GitHub is the AI-powered developer platform to build, scale, and deliver secure software. "
                "We make it easier for developers to be developers: to work together, to solve challenging problems, and to "
                "create the world’s most important technologies. We foster a collaborative community that can come "
                "together—as individuals and in teams—to create the future of software and make a difference in the world.",
                "TikTok profile github: The AI-powered developer platform to build, scale, and deliver secure software.",
            ], h.data('DESCRIPTION_ABSTRACT'))
            # The display names all equal the username, so nothing new to report.
            self.assertFalse([d for d in h.data('RAW_RIR_DATA') if d.startswith('Possible full name')])
            # GitHub's location is a country's long name, which countryNameFromName() knows
            self.assertEqual(["United States"], h.data('COUNTRY_NAME'))
            self.assertEqual([], h.data('EMAILADDR'))

            raws = [json.loads(d) for d in h.data('RAW_RIR_DATA')]
            self.assertEqual(['Github', 'Youtube', 'Tiktok'], [r['site'] for r in raws])
            self.assertEqual('97319', raws[0]['extra']['followers'])
            self.assertEqual('UC7c3Kb6jYCRj4JOHHZTxKsQ', raws[1]['extra']['youtube_channel_id'])

            github = h.emitted('ACCOUNT_EXTERNAL_OWNED')[0]
            self.assertIs(github, h.emitted('GEOINFO')[0].sourceEvent)
            self.assertEqual('USERNAME', github.sourceEvent.eventType)
            self.assertEqual(100, github.confidence)
            self.assertEqual([], h.unmatched)

    # ---- username-only matches and profiles linked from the target ----

    DETAIL_TYPES = {'GEOINFO', 'COUNTRY_NAME', 'LINKED_URL_EXTERNAL', 'SOCIAL_MEDIA', 'EMAILADDR', 'EMAILADDR_GENERIC',
                    'HUMAN_NAME'}

    def test_username_only_matches_report_no_personal_details(self):
        # The same captures as the mapping tests above, with default options: a hit found only
        # because its name equals a USERNAME may be a namesake, so it gets the account, its
        # description and the raw data, and never a location, e-mail address or links.
        self.assertFalse(sfp_tool_userscanner.opts['username_details'])
        for fixture, name in (('github.json', 'github'), ('zalando.json', 'zalando'), ('nodejs.json', 'nodejs'),
                              ('lichess.json', 'lichess')):
            with self.subTest(fixture=fixture), self.harness(target=name, batch_size=100) as h:
                self.run_with(h, FakeRun(respond(fixture)), 'USERNAME', name)
                self.assertTrue(h.data('ACCOUNT_EXTERNAL_OWNED'))
                self.assertTrue(h.data('RAW_RIR_DATA'))
                self.assertLessEqual(h.types(), {'ACCOUNT_EXTERNAL_OWNED', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'})
                self.assertFalse(h.types() & self.DETAIL_TYPES)
        with self.harness(batch_size=100) as h:
            self.run_with(h, FakeRun(respond('github.json')), 'USERNAME', 'github')
            self.assertEqual(3, len(h.data('ACCOUNT_EXTERNAL_OWNED')))
            self.assertEqual(3, len(h.data('DESCRIPTION_ABSTRACT')))
        with self.harness(target='zalando', batch_size=100) as h:
            self.run_with(h, FakeRun(respond('zalando.json')), 'USERNAME', 'zalando')
            # A possible full name stays raw data, as with details.
            self.assertIn("Possible full name: Zalando SE", h.data('RAW_RIR_DATA'))
            self.assertEqual([], h.data('EMAILADDR'))

    def test_profile_linked_from_the_target_keeps_its_details(self):
        # sfp_social reports the name in a profile link of the target's pages as a USERNAME whose
        # parent is that link. The hit for that very profile gets its details; the same name's
        # hits on other sites (YouTube, TikTok here) are still username-only matches.
        for parent_type, parent_data in (('LINKED_URL_EXTERNAL', 'https://github.com/github'),
                                         ('SOCIAL_MEDIA', 'Github: <SFURL>https://www.github.com/github</SFURL>')):
            with self.subTest(parent=parent_type), self.harness(batch_size=100) as h:
                link = h.event(parent_type, parent_data, module='sfp_social')
                with mock.patch('modules.sfp_tool_userscanner.subprocess.run', side_effect=FakeRun(respond('github.json'))):
                    h.run('USERNAME', 'github', source=link)
                github = h.emitted('ACCOUNT_EXTERNAL_OWNED')[0]
                self.assertEqual("GitHub (Category: coding)\n<SFURL>https://github.com/github</SFURL>", github.data)
                self.assertEqual(["United States of America"], h.data('GEOINFO'))
                self.assertEqual(["United States"], h.data('COUNTRY_NAME'))
                self.assertEqual(["https://github.com/about"], h.data('LINKED_URL_EXTERNAL'))
                for evt in h.emitted('GEOINFO') + h.emitted('COUNTRY_NAME') + h.emitted('LINKED_URL_EXTERNAL'):
                    self.assertIs(github, evt.sourceEvent)
                # The YouTube hit's channel link is a detail of another site's account.
                self.assertEqual([], h.data('SOCIAL_MEDIA'))

        # The same name is often checked first for another reason (an e-mail address's local part):
        # when it arrives again read from the profile link, that profile's details follow, without
        # running the tool again.
        with self.harness(batch_size=100) as h:
            fake = FakeRun(respond('github.json'))
            with mock.patch('modules.sfp_tool_userscanner.subprocess.run', side_effect=fake):
                h.run('USERNAME', 'github')
                self.assertFalse(h.types() & self.DETAIL_TYPES)
                link = h.event('LINKED_URL_EXTERNAL', 'https://github.com/github', module='sfp_spider')
                h.run('USERNAME', 'github', source=link)
                h.run('USERNAME', 'github', source=link)
            self.assertEqual(1, len(fake.calls))
            github = h.emitted('ACCOUNT_EXTERNAL_OWNED')[0]
            self.assertEqual(["United States of America"], h.data('GEOINFO'))
            self.assertEqual(["United States"], h.data('COUNTRY_NAME'))
            self.assertEqual(["https://github.com/about"], h.data('LINKED_URL_EXTERNAL'))
            self.assertEqual([], h.data('SOCIAL_MEDIA'))
            for evt in h.emitted('GEOINFO') + h.emitted('LINKED_URL_EXTERNAL'):
                self.assertIs(github, evt.sourceEvent)

        # A link to another account on the same site, or to another site, is not that profile.
        for parent_type, parent_data in (('LINKED_URL_EXTERNAL', 'https://github.com/someone-else'),
                                         ('LINKED_URL_EXTERNAL', 'https://gitlab.com/github'),
                                         ('LINKED_URL_EXTERNAL', 'https://github.com/12345'),
                                         ('INTERNET_NAME', 'github.com')):
            with self.subTest(parent=parent_data), self.harness(batch_size=100) as h:
                parent = h.event(parent_type, parent_data, module='sfp_social')
                with mock.patch('modules.sfp_tool_userscanner.subprocess.run', side_effect=FakeRun(respond('github.json'))):
                    h.run('USERNAME', 'github', source=parent)
                self.assertEqual(3, len(h.data('ACCOUNT_EXTERNAL_OWNED')))
                self.assertFalse(h.types() & self.DETAIL_TYPES)

    def test_root_only_hits_need_report_unlinked_hits(self):
        with self.harness(batch_size=100, report_unlinked_hits=True) as h:
            self.run_with(h, FakeRun(respond('github.json')), 'USERNAME', 'github')
            self.assertIn("Discord (Category: social)\nUsername github is registered (Discord has no public profile URL)",
                          h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_error_rows_produce_nothing(self):
        rows = [r for r in fixture_json('sfp_tool_userscanner/github.json') if r['status'] == 'Error']
        self.assertEqual(['X (twitter)', 'Twitch'], [r['site_name'] for r in rows])
        with self.harness(batch_size=100) as h:
            with mock.patch.object(h.module, 'info') as info:
                self.run_with(h, FakeRun(respond(text=json.dumps(rows))), 'USERNAME', 'github')
            self.assertEqual([], h.events)
            self.assertFalse(h.module.errorState)
            self.assertTrue(any('2 of 2 checks failed' in c.args[0] for c in info.call_args_list))

    def test_lichess_links_are_normalised(self):
        with self.harness(target='lichess', batch_size=100, username_details=True) as h:
            self.run_with(h, FakeRun(respond('lichess.json')), 'USERNAME', 'lichess')
            self.assertEqual(["lichess.org (Category: gaming)\n<SFURL>https://lichess.org/@/lichess</SFURL>"],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual([
                "https://www.youtube.com/channel/UCr6RfQga70yMM9-nuzAYTsA",
                "https://twitch.tv/lichessdotorg",
                "https://discord.gg/lichess",
                "https://www.instagram.com/lichessdotorg/",
                "https://t.me/lichessdotorg",
            ], h.data('LINKED_URL_EXTERNAL'))
            # The bio is a bare image URL: not a description.
            self.assertEqual([], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual([], h.data('GEOINFO'))

    def test_nodejs_org_name_and_links(self):
        with self.harness(target='nodejs', batch_size=100, username_details=True) as h:
            self.run_with(h, FakeRun(respond('nodejs.json')), 'USERNAME', 'nodejs')
            self.assertEqual(["GitHub (Category: coding)\n<SFURL>https://github.com/nodejs</SFURL>"],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertIn("Possible full name: Node.js", h.data('RAW_RIR_DATA'))
            # website and links overlap; the bare "twitter": "nodejs" handle is not a URL.
            self.assertEqual(["https://nodejs.org", "https://bsky.app/profile/nodejs.org", "https://twitter.com/nodejs"],
                             h.data('LINKED_URL_EXTERNAL'))
            self.assertEqual([], h.data('HUMAN_NAME'))

    def test_zalando_public_email_and_location(self):
        with self.harness(target='zalando', batch_size=100, username_details=True) as h:
            self.run_with(h, FakeRun(respond('zalando.json')), 'USERNAME', 'zalando')
            self.assertEqual(["opensource@zalando.de"], h.data('EMAILADDR'))
            self.assertEqual(["Berlin, Dublin, Helsinki, Dortmund, Erfurt, Mönchengladbach, Hamburg"], h.data('GEOINFO'))
            self.assertEqual([], h.data('COUNTRY_NAME'))
            self.assertIn("Possible full name: Zalando SE", h.data('RAW_RIR_DATA'))
            self.assertEqual(["https://tech.zalando.com"], h.data('LINKED_URL_EXTERNAL'))

    def test_generic_email_is_email_generic(self):
        with self.harness(target='zalando', batch_size=100, _genericusers='opensource,info', username_details=True) as h:
            self.run_with(h, FakeRun(respond('zalando.json')), 'USERNAME', 'zalando')
            self.assertEqual(["opensource@zalando.de"], h.data('EMAILADDR_GENERIC'))
            self.assertEqual([], h.data('EMAILADDR'))

    def test_chesscom_unknown_country_code_is_ignored(self):
        with self.harness(target='chesscom', batch_size=100, username_details=True) as h:
            self.run_with(h, FakeRun(respond('chesscom.json')), 'USERNAME', 'chesscom')
            self.assertEqual(["Chess.com (Category: gaming)\n<SFURL>https://www.chess.com/member/chesscom</SFURL>"],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertIn("Possible full name: Chess.com Team", h.data('RAW_RIR_DATA'))
            # chess.com uses "XX" for "international"
            self.assertEqual([], h.data('COUNTRY_NAME'))
            self.assertEqual([], h.data('GEOINFO'))

    def test_free_text_location_never_maps_state_codes_to_countries(self):
        # The real zalando row with its location swapped in-test: a trailing
        # two-letter part of a free-text location is usually a US state.
        for location, countries in (("San Francisco, CA", []), ("Atlanta, GA", []),
                                    ("Istanbul, Turkey", ["Turkey"]), ("Ankara, Türkiye", ["Turkey"]),
                                    ("Amsterdam, The Netherlands", ["Netherlands"]),
                                    ("Amman, Hashemite Kingdom of Jordan", ["Jordan"])):
            with self.subTest(location=location):
                rows = fixture_json('sfp_tool_userscanner/zalando.json')
                rows[0]['extra']['location'] = location
                with self.harness(target='zalando', batch_size=100, username_details=True) as h:
                    self.run_with(h, FakeRun(respond(text=json.dumps(rows))), 'USERNAME', 'zalando')
                    self.assertEqual([location], h.data('GEOINFO'))
                    self.assertEqual(countries, h.data('COUNTRY_NAME'))

    def test_country_field_accepts_other_country_names(self):
        # The real chess.com row with its country field swapped in-test.
        for country, countries in (('TÜRKİYE', ['Turkey']), ('Czechia', ['Czech Republic']), ('Republic of Lithuania', ['Lithuania'])):
            with self.subTest(country=country):
                rows = fixture_json('sfp_tool_userscanner/chesscom.json')
                rows[0]['extra']['country'] = country
                with self.harness(target='chesscom', batch_size=100, username_details=True) as h:
                    self.run_with(h, FakeRun(respond(text=json.dumps(rows))), 'USERNAME', 'chesscom')
                    self.assertEqual(countries, h.data('COUNTRY_NAME'))

    def test_chesscom_country_code_maps_to_country_name(self):
        # Same real row with the country code swapped, to exercise the code -> name path.
        rows = fixture_json('sfp_tool_userscanner/chesscom.json')
        rows[0]['extra']['country'] = 'TR'
        with self.harness(target='chesscom', batch_size=100, username_details=True) as h:
            self.run_with(h, FakeRun(respond(text=json.dumps(rows))), 'USERNAME', 'chesscom')
            self.assertEqual(["Turkey"], h.data('COUNTRY_NAME'))

    def test_roblox_numeric_profile_url(self):
        with self.harness(target='Roblox', batch_size=100) as h:
            self.run_with(h, FakeRun(respond('roblox.json')), 'USERNAME', 'Roblox')
            # By name, as sfp_accounts and sfp_gamingprofiles report it; the id URL stays in the raw data.
            self.assertEqual(["Roblox (Category: gaming)\n<SFURL>https://www.roblox.com/users/profile?username=Roblox</SFURL>"],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual(1, raw['extra']['uid'])
            self.assertIs(True, raw['extra']['is_verified'])
            self.assertEqual(1, len(h.data('DESCRIPTION_ABSTRACT')))
            self.assertTrue(h.data('DESCRIPTION_ABSTRACT')[0].startswith("Roblox profile Roblox: Welcome to the Roblox profile!"))

    def test_discourse_forums_including_turkish_pardus(self):
        with self.harness(target='system', batch_size=100, ignoreworddict=False) as h:
            self.run_with(h, FakeRun(respond('discourse_system.json')), 'USERNAME', 'system')
            self.assertEqual([
                "Blizzhackers (Category: Gaming)\n<SFURL>https://blizzhackers.discourse.group/u/system</SFURL>",
                "Pardus (Category: Dev)\n<SFURL>https://forum.pardus.org.tr/u/system</SFURL>",
            ], h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertFalse([d for d in h.data('RAW_RIR_DATA') if d.startswith('Possible full name')])

    def test_telegram_official_channel(self):
        with self.harness(target='telegram', batch_size=100, ignoreworddict=False) as h:
            self.run_with(h, FakeRun(respond('telegram.json')), 'USERNAME', 'telegram')
            self.assertEqual(["Telegram (Category: social)\n<SFURL>https://t.me/telegram</SFURL>"],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            # No extra or media: no RAW event
            self.assertEqual([], h.data('RAW_RIR_DATA'))

    # ---- negative paths ----

    def test_not_found_produces_nothing(self):
        with self.harness(target='sfzq7x9k2vtq8m', batch_size=100) as h:
            fake = FakeRun(respond('notfound.json'))
            self.run_with(h, fake, 'USERNAME', 'sfzq7x9k2vtq8m')
            self.assertEqual(1, len(fake.calls))
            self.assertEqual([], h.events)

    def test_rows_for_other_targets_are_ignored(self):
        with self.harness(target='someoneelse', batch_size=100) as h:
            self.run_with(h, FakeRun(respond('github.json')), 'USERNAME', 'someoneelse')
            self.assertEqual([], h.events)

    def test_word_and_name_filters(self):
        with self.harness(target='telegram') as h:
            events, run = self.run_with(h, FakeRun(), 'USERNAME', 'telegram')
            self.assertEqual([], events)
            run.assert_not_called()

    def test_site_path_names_are_skipped(self):
        # Real rows from --username=signup (2026-11-29 07:32 UTC): vk.com/signup is a
        # generic "VK | VK" page and pinterest.com/signup/ redirects to the home page,
        # yet both modules call it Found. "signup" is not in the word dictionary.
        rows = fixture_json('sfp_tool_userscanner/signup_softpage.json')
        self.assertEqual({'Found'}, {r['status'] for r in rows})
        with self.harness(target='signup') as h:
            self.assertNotIn('signup', h.module.words)
        for name in ('signup', 'SignIn', 'oauth2', 'wp-admin'):
            with self.subTest(name=name):
                with self.harness(target=name) as h:
                    _, run = self.run_with(h, FakeRun(), 'USERNAME', name)
                    run.assert_not_called()
        # With the filter off, the soft pages come back as hits, which is why it is on by default.
        with self.harness(target='signup', ignoreworddict=False, batch_size=100) as h:
            self.run_with(h, FakeRun(respond('signup_softpage.json')), 'USERNAME', 'signup')
            self.assertEqual(["VK (Category: social)\n<SFURL>https://vk.com/signup</SFURL>",
                              "Pinterest (Category: social)\n<SFURL>https://www.pinterest.com/signup/</SFURL>"],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_generic_usernames_are_skipped(self):
        with self.harness(target='admin', ignoreworddict=False) as h:
            _, run = self.run_with(h, FakeRun(), 'USERNAME', 'admin')
            run.assert_not_called()

    def test_unsafe_usernames_never_reach_the_tool(self):
        for bad in ('john[a-z]', '-rf', 'a b', '../x', 'x' * 65, 'bob', '.hidden', 'name/../x', 'ünïcode', 'a{1,3}b'):
            with self.subTest(bad=bad):
                with self.harness(target=bad, ignorenamedict=False, ignoreworddict=False) as h:
                    _, run = self.run_with(h, FakeRun(), 'USERNAME', bad)
                    run.assert_not_called()
                    self.assertFalse(h.module.errorState)

    def test_duplicates_and_max_targets(self):
        with self.harness(batch_size=100, max_targets=2) as h:
            fake = FakeRun()
            with mock.patch('modules.sfp_tool_userscanner.subprocess.run', side_effect=fake):
                for user in ('github', 'GitHub', 'lichess', 'roblox'):
                    h.run('USERNAME', user)
            self.assertEqual(['--username=github', '--username=lichess'], [c['argv'][1] for c in fake.calls])

    def test_missing_or_blank_path_sets_error_state(self):
        for path in ('', '   ', '/nonexistent/user-scanner'):
            with self.subTest(path=path):
                with self.harness(userscanner_path=path) as h:
                    with mock.patch.object(h.module, 'error') as error:
                        _, run = self.run_with(h, FakeRun(), 'USERNAME', 'github')
                    run.assert_not_called()
                    self.assertTrue(h.module.errorState)
                    error.assert_called_once()

    def test_non_executable_path_sets_error_state(self):
        os.chmod(self.exe, 0o644)
        with self.harness() as h:
            _, run = self.run_with(h, FakeRun(), 'USERNAME', 'github')
            run.assert_not_called()
            self.assertTrue(h.module.errorState)

    def test_tool_vanishing_sets_error_state(self):
        with self.harness(batch_size=100) as h:
            self.run_with(h, FakeRun(respond(raises=FileNotFoundError(2, 'No such file'))), 'USERNAME', 'github')
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.events)

    def test_timeout_skips_one_batch_only(self):
        with self.harness(target='telegram', modules='github,telegram', batch_size=1, ignoreworddict=False) as h:
            fake = FakeRun(respond(raises=subprocess.TimeoutExpired(['user-scanner'], 300)), respond('telegram.json'))
            self.run_with(h, fake, 'USERNAME', 'telegram')
            self.assertEqual([['github'], ['telegram']], [fake.modules(0), fake.modules(1)])
            self.assertEqual(["Telegram (Category: social)\n<SFURL>https://t.me/telegram</SFURL>"],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertFalse(h.module.errorState)

    def test_unknown_module_is_dropped_and_batch_retried(self):
        stdout = fixture_text('sfp_tool_userscanner/unknown_module.stdout.txt')
        with self.harness(modules='github,notarealmodule', extra_modules='', batch_size=100) as h:
            h.module.opts['verify_transport'] = False
            fake = FakeRun(respond(rc=1, stdout=stdout), respond('github.json'), respond('notfound.json'))
            # notarealmodule is not vetted, so only verified installs may run it; pretend this one is.
            with mock.patch.object(sfp_tool_userscanner, 'selectModules', return_value=['github', 'notarealmodule']):
                self.run_with(h, fake, 'USERNAME', 'github')
            self.assertEqual(['github', 'notarealmodule'], fake.modules(0))
            self.assertEqual(['github'], fake.modules(1))
            self.assertIn(('user_scan', 'notarealmodule'), h.module.dropped)
            self.assertIn("GitHub (Category: coding)\n<SFURL>https://github.com/github</SFURL>", h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_unknown_module_outside_the_batch_is_not_retried(self):
        # The real message, naming a module that is not in this batch: rerunning it unchanged would loop.
        stdout = fixture_text('sfp_tool_userscanner/unknown_module.stdout.txt')
        with self.harness(modules='github', batch_size=100) as h:
            fake = FakeRun(respond(rc=1, stdout=stdout), respond(rc=1, stdout=stdout))
            self.run_with(h, fake, 'USERNAME', 'github')
            self.assertEqual(1, len(fake.calls))
            self.assertEqual([], h.events)

    def test_exit_zero_without_report_logs_an_error(self):
        with self.harness(batch_size=100) as h:
            with mock.patch.object(h.module, 'error') as error:
                self.run_with(h, FakeRun(respond()), 'USERNAME', 'github')
            self.assertEqual([], h.events)
            self.assertFalse(h.module.errorState)
            self.assertIn('wrote no results', error.call_args.args[0])

    def test_malformed_reports_log_errors(self):
        truncated = fixture_text('sfp_tool_userscanner/github.json')[:300]
        for body in (truncated, '{"status": "Found"}', '["Found"]', ''):
            with self.subTest(body=body[:20]):
                with self.harness(batch_size=100) as h:
                    with mock.patch.object(h.module, 'error') as error:
                        self.run_with(h, FakeRun(respond(text=body)), 'USERNAME', 'github')
                    self.assertEqual([], h.events)
                    error.assert_called_once()
                    self.assertFalse(h.module.errorState)

    def test_other_exit_codes_log_the_last_line(self):
        usage = "usage: user-scanner [-h] ...\nuser-scanner: error: argument -u/--username: expected one argument\n"
        with self.harness(batch_size=100) as h:
            with mock.patch.object(h.module, 'error') as error:
                self.run_with(h, FakeRun(respond(rc=2, stderr=usage)), 'USERNAME', 'github')
            self.assertEqual([], h.events)
            self.assertIn('expected one argument', error.call_args.args[0])
            self.assertFalse(h.module.errorState)

    # ---- invocation contract ----

    def test_argv_env_and_config(self):
        with self.harness() as h:
            fake = FakeRun()
            self.run_with(h, fake, 'USERNAME', 'github')

            self.assertEqual(2, len(fake.calls))  # 49 vetted modules in batches of 25
            requested = sum((fake.modules(i) for i in range(2)), [])
            self.assertEqual(TIER_A, requested)
            for call in fake.calls:
                argv, kwargs = call['argv'], call['kwargs']
                self.assertEqual(self.exe, argv[0])
                self.assertEqual('--username=github', argv[1])
                self.assertEqual('json', argv[argv.index('-f') + 1])
                self.assertEqual('1', argv[argv.index('-s') + 1])
                self.assertEqual('15', argv[argv.index('-t') + 1])
                self.assertEqual('4', argv[argv.index('-C') + 1])
                self.assertIn('--no-nsfw', argv)
                for flag in FORBIDDEN_FLAGS:
                    self.assertNotIn(flag, argv)
                self.assertNotIn('-P', argv)
                self.assertIs(subprocess.DEVNULL, kwargs['stdin'])
                self.assertNotIn('shell', kwargs)
                # Decoded as UTF-8 with replacement, not with SpiderFoot's locale
                self.assertEqual(('utf-8', 'replace'), (kwargs['encoding'], kwargs['errors']))
                self.assertNotIn('text', kwargs)
                self.assertEqual(300, kwargs['timeout'])
                self.assertEqual({'auto_update_status': False, 'auto_hudson_prompt': False,
                                  'auto_loud_single_module_prompt': True}, call['config'])
                self.assertEqual(kwargs['cwd'], os.path.dirname(call['env']['USER_SCANNER_CONFIG']))
                self.assertEqual(kwargs['cwd'], os.path.dirname(argv[argv.index('-o') + 1]))
                self.assertFalse(set(call['env']) - {'PATH', 'HOME', 'LANG', 'PYTHONIOENCODING', 'NO_COLOR',
                                                     'USER_SCANNER_CONFIG', 'SSL_CERT_FILE', 'SSL_CERT_DIR'})
            # The private temp directory is gone afterwards
            self.assertFalse(os.path.exists(fake.calls[0]['kwargs']['cwd']))

    def test_blocked_and_availability_modules_are_filtered(self):
        with self.harness(modules='github,twitch,steam,discord,x', extra_modules='imgur,reddit,medal') as h:
            fake = FakeRun()
            self.run_with(h, fake, 'USERNAME', 'github')
            self.assertEqual(['github'], fake.modules())

    def test_unvetted_modules_need_a_verified_install(self):
        with self.harness(modules='github', extra_modules='newsite') as h:
            fake = FakeRun()
            self.run_with(h, fake, 'USERNAME', 'github')
            self.assertEqual(['github'], fake.modules())

    def test_availability_checks_report_discord_with_low_confidence(self):
        with self.harness(modules='github', availability_checks=True, batch_size=100) as h:
            fake = FakeRun(respond('github.json'))
            self.run_with(h, fake, 'USERNAME', 'github')
            self.assertEqual(['github', 'discord', 'x', 'medal'], fake.modules())
            discord = [e for e in h.emitted('ACCOUNT_EXTERNAL_OWNED') if e.data.startswith('Discord')]
            self.assertEqual(["Discord (Category: social)\nUsername github is registered (Discord has no public profile URL)"],
                             [e.data for e in discord])
            self.assertEqual(50, discord[0].confidence)

    def test_proxy_is_passed_as_socks5h(self):
        with self.harness(_socks1type='TOR', _socks2addr='127.0.0.1', _socks3port='9050', batch_size=100) as h:
            fake = FakeRun()
            self.run_with(h, fake, 'USERNAME', 'github')
            argv = fake.calls[0]['argv']
            self.assertIn('-P', argv)
            self.assertEqual("socks5h://127.0.0.1:9050\n", fake.calls[0]['proxies'])

    def test_http_proxy_with_credentials(self):
        with self.harness(_socks1type='HTTP', _socks2addr='10.0.0.1', _socks3port='8080',
                          _socks4user='u', _socks5pwd='p@ss', batch_size=100) as h:
            fake = FakeRun()
            self.run_with(h, fake, 'USERNAME', 'github')
            self.assertEqual("http://u:p%40ss@10.0.0.1:8080\n", fake.calls[0]['proxies'])

    def test_unsupported_proxy_refuses_to_run(self):
        with self.harness(_socks1type='4', _socks2addr='127.0.0.1', _socks3port='1080') as h:
            _, run = self.run_with(h, FakeRun(), 'USERNAME', 'github')
            run.assert_not_called()
            self.assertTrue(h.module.errorState)

    def test_proxy_can_be_disabled(self):
        with self.harness(_socks1type='4', _socks2addr='127.0.0.1', _socks3port='1080', use_proxy=False, batch_size=100) as h:
            fake = FakeRun()
            self.run_with(h, fake, 'USERNAME', 'github')
            self.assertNotIn('-P', fake.calls[0]['argv'])

    # ---- email mode ----

    def test_email_is_ignored_unless_opted_in(self):
        with self.harness(target='nobody@example.com', target_type='EMAILADDR', skip_reserved_domains=False) as h:
            _, run = self.run_with(h, FakeRun(), 'EMAILADDR', 'nobody@example.com')
            run.assert_not_called()

    def test_email_checks_report_registered_sites_with_low_confidence(self):
        with self.harness(target='nobody@example.com', target_type='EMAILADDR', email_checks=True,
                          skip_reserved_domains=False, email_modules='ravelry,gravatar,x,chess_com,anilist') as h:
            fake = FakeRun(respond('email_example.json'))
            self.run_with(h, fake, 'EMAILADDR', 'nobody@example.com')

            argv = fake.calls[0]['argv']
            self.assertEqual('--email=nobody@example.com', argv[1])
            self.assertEqual(['gravatar', 'x', 'chess_com'], fake.modules())
            self.assertNotIn('--allow-loud', argv)

            accounts = h.emitted('ACCOUNT_EXTERNAL_OWNED')
            self.assertEqual(["X (twitter) (Category: Social)\n<SFURL>https://x.com</SFURL>",
                              "Chess.com (Category: Gaming)\n<SFURL>https://chess.com</SFURL>"], [e.data for e in accounts])
            self.assertEqual([50, 50], [e.confidence for e in accounts])
            raws = h.data('RAW_RIR_DATA')
            self.assertTrue(raws[0].startswith("user-scanner reports nobody@example.com registered on X (twitter) (unverified)\n"))
            # Skipped (loud) and Not Registered rows produce nothing
            self.assertFalse([d for d in h.data('ACCOUNT_EXTERNAL_OWNED') if 'Ravelry' in d or 'Gravatar' in d])

    def test_email_modules_never_leave_the_vetted_list(self):
        with self.harness(target='someone@spiderfoot.net', target_type='EMAILADDR', email_checks=True,
                          email_modules='ravelry,anilist,mastodon,facebook,instagram') as h:
            _, run = self.run_with(h, FakeRun(), 'EMAILADDR', 'someone@spiderfoot.net')
            run.assert_not_called()

    def test_reserved_and_invalid_addresses_are_skipped(self):
        for addr in ('nobody@example.com', 'a@b.example', 'x@host.test', 'x@foo.invalid', 'x@me.localhost', 'not-an-email'):
            with self.subTest(addr=addr):
                with self.harness(target=addr, target_type='EMAILADDR', email_checks=True) as h:
                    _, run = self.run_with(h, FakeRun(), 'EMAILADDR', addr)
                    run.assert_not_called()

    def test_own_email_events_are_ignored(self):
        with self.harness(target='someone@spiderfoot.net', target_type='EMAILADDR', email_checks=True) as h:
            evt = h.event('EMAILADDR', 'someone@spiderfoot.net', module=h.module.__name__)
            with mock.patch('modules.sfp_tool_userscanner.subprocess.run') as run:
                h.module.handleEvent(evt)
            run.assert_not_called()

    # ---- transport guard over an installed package ----

    def package(self, files: dict) -> str:
        root = Path(self._dir.name, 'site', 'user_scanner')
        for rel, text in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        (root / 'email_scan').mkdir(exist_ok=True)
        return str(root)

    # Real import lines from user-scanner 1.5.2.6 user_scan/social/telegram.py and user_scan/gaming/dataquest.py
    TELEGRAM = "import re\n\nfrom user_scanner.core.orchestrator import generic_validate\nfrom user_scanner.core.result import Result\n"
    DATAQUEST = ("import urllib.parse\n\nfrom user_scanner.core.helpers import get_random_user_agent\n"
                 "from user_scanner.core.impersonate import impersonate_validate\nfrom user_scanner.core.orchestrator import Result\n")

    def test_transport_guard_drops_impersonating_modules(self):
        pkg = self.package({
            'user_scan/social/telegram.py': self.TELEGRAM,
            'user_scan/gaming/dataquest.py': self.DATAQUEST,
            'user_scan/gaming/steam.py': self.DATAQUEST,
            'user_scan/gaming/newsite.py': self.TELEGRAM,
            'user_scan/gaming/sneaky.py': "from user_scanner.core.wrapper import fetch\n",
            'user_scan/gaming/keyed.py': "HEADERS = {'Client-ID': 'abc'}\n",
            'user_scan/adult/naughty.py': self.TELEGRAM,
            'core/wrapper.py': "from curl_cffi import requests\n",
            'core/orchestrator.py': "import httpx\n",
        })
        with self.harness(target='telegram', modules='telegram,github', verify_transport=True, ignoreworddict=False,
                          extra_modules='steam,dataquest,newsite,sneaky,keyed,naughty', batch_size=100) as h:
            fake = FakeRun(respond('telegram.json'), probe=pkg)
            with mock.patch.object(h.module, 'info') as info:
                self.run_with(h, fake, 'USERNAME', 'telegram')
            self.assertEqual(1, len(fake.probes))
            probe_argv = fake.probes[0][0]
            self.assertEqual(['/nonexistent/python', '-I', '-c'], probe_argv[:3])
            self.assertNotIn('import user_scanner', probe_argv[3])
            # github is vetted but not installed in this fake package
            self.assertEqual(['telegram', 'newsite'], fake.modules())
            messages = ' '.join(c.args[0] for c in info.call_args_list)
            self.assertIn("Ignoring blocked user-scanner module: steam", messages)
            for stem, reason in (('dataquest', 'browser impersonation'), ('sneaky', 'browser impersonation'),
                                 ('keyed', 'embedded credential'), ('naughty', 'adult category'),
                                 ('github', 'not installed')):
                self.assertIn(f"Dropping user-scanner module {stem}: ", messages)
                self.assertIn(reason, messages)

    def test_transport_guard_follows_submodule_and_multi_line_imports(self):
        wrapper = "from curl_cffi import requests\n"
        pkg = self.package({
            'user_scan/social/telegram.py': self.TELEGRAM,
            # "from package import submodule": the submodule file is what gets imported
            'user_scan/gaming/viasub.py': "import re\n\nfrom user_scanner.core import wrapper\n",
            'user_scan/gaming/viaparen.py': "from user_scanner.core import (\n    result,\n    wrapper,\n)\n",
            # the second of two consecutive import lines must still be followed
            'user_scan/gaming/secondline.py': ("from user_scanner.core.result import Result\n"
                                               "from user_scanner.core.wrapper import fetch\n"),
            # dotted names map to underscores, as the CLI does ("cv.ee" -> cv_ee.py)
            'user_scan/other/cv_ee.py': self.TELEGRAM,
            'core/__init__.py': "",
            'core/result.py': "class Result:\n    pass\n",
            'core/wrapper.py': wrapper,
            'core/orchestrator.py': "import httpx\n",
        })
        with self.harness(target='telegram', modules='telegram', verify_transport=True, ignoreworddict=False,
                          extra_modules='viasub,viaparen,secondline,cv.ee', batch_size=100) as h:
            fake = FakeRun(respond('telegram.json'), probe=pkg)
            with mock.patch.object(h.module, 'info') as info:
                self.run_with(h, fake, 'USERNAME', 'telegram')
            self.assertEqual(['telegram', 'cv.ee'], fake.modules())
            messages = ' '.join(c.args[0] for c in info.call_args_list)
            for stem in ('viasub', 'viaparen', 'secondline'):
                self.assertIn(f"Dropping user-scanner module {stem}: browser impersonation.", messages)

    def test_transport_guard_checks_email_modules_for_login_or_reset_flows(self):
        pkg = self.package({
            'email_scan/social/gravatar.py': "import httpx\n\nasync def validate_gravatar(email):\n    pass\n",
            'email_scan/social/x.py': "URL = 'https://api.x.com/i/users/password_reset'\n",
            'email_scan/gaming/chess_com.py': "URL = 'https://www.chess.com/login'\n",
            'user_scan/social/telegram.py': self.TELEGRAM,
        })
        with self.harness(target='someone@spiderfoot.net', target_type='EMAILADDR', email_checks=True,
                          verify_transport=True, email_modules='gravatar,x,chess_com') as h:
            fake = FakeRun(probe=pkg)
            self.run_with(h, fake, 'EMAILADDR', 'someone@spiderfoot.net')
            self.assertEqual(['gravatar'], fake.modules())

    def test_unlocatable_package_runs_vetted_modules_only(self):
        with self.harness(modules='telegram', extra_modules='newsite', verify_transport=True, batch_size=100,
                          target='telegram', ignoreworddict=False) as h:
            fake = FakeRun(probe=None)
            self.run_with(h, fake, 'USERNAME', 'telegram')
            self.assertEqual(['telegram'], fake.modules())

    def test_package_found_next_to_a_venv_executable(self):
        root = Path(self._dir.name)
        pkg = root / 'lib' / 'python3.13' / 'site-packages' / 'user_scanner'
        (pkg / 'user_scan' / 'social').mkdir(parents=True)
        (pkg / 'email_scan').mkdir()
        (pkg / 'user_scan' / 'social' / 'telegram.py').write_text(self.TELEGRAM)
        with self.harness(modules='telegram', verify_transport=True, target='telegram', ignoreworddict=False) as h:
            fake = FakeRun(probe=None)
            self.run_with(h, fake, 'USERNAME', 'telegram')
            self.assertEqual(pkg.resolve(), h.module.package.resolve())
            self.assertEqual(['telegram'], fake.modules())


if __name__ == '__main__':
    unittest.main()
