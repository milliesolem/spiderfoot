"""Offline tests for sfp_tool_ghunt.

GHunt is never run: subprocess.run is patched. Fixtures in
fixtures/sfp_tool_ghunt/:

  email_no_session.stdout.txt / .stderr.txt
      REAL streams of `ghunt email nobody@example.com --json x.json` from GHunt
      git master 5ee8939 with an empty HOME (no creds.m), 2026-11-29 06:02 UTC, rc=1.
  email_corrupt_session.stderr.txt
      REAL stderr of the same command with a deliberately corrupt (synthetic,
      secret-free) creds.m, 2026-11-29 06:02 UTC, rc=1.
  email_skeleton.json / drive_skeleton.json
      NOT a live capture: the JSON layout GHunt 5ee8939 writes for `email` and
      `drive`, produced by GHunt's own GHuntEncoder from default-constructed
      GHunt result objects (no session was available to capture a real one).
      Tests fill in the few fields they need.

  calendar_public_holidays.ics
      REAL head (calendar header and first event, CRLF kept) of
      GET https://calendar.google.com/calendar/ical/en.usa%23holiday%40group.v.calendar.google.com/public/basic.ics,
      Google's public US holiday calendar, 2026-11-29 15:37 UTC: HTTP 200, text/calendar (120,685 bytes whole).
      The same URL with a literal "@" gave the same answer.
  calendar_closed_404.html
      REAL body of the same feed URL for qzx7kv2wpl9m%40gmail.com (no such public calendar), 15:38 UTC:
      HTTP 404, text/html (Google's error page, in Finnish for this datacenter IP).

Strings marked "source-derived" are literal messages from GHunt 5ee8939
(modules/email.py, helpers/gmaps.py, helpers/auth.py) for paths that need a
live Google session to reach.
"""

import builtins
import copy
import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock


from modules.sfp_tool_ghunt import sfp_tool_ghunt
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

GAIA = '123456789012345678901'  # synthetic 21-digit Gaia ID
BANNER = fixture_text('sfp_tool_ghunt/email_no_session.stdout.txt')
# source-derived: ghunt/modules/email.py and ghunt/modules/drive.py at 5ee8939
NOT_FOUND = "[-] The target wasn't found.\n"
NOT_PUBLIC = "[!] You have this person in these containers :\n- Contact\n[-] Given information does not match a public Google Account.\n"
FILE_NOT_FOUND = "[-] The file wasn't found.\n"
# source-derived: ghunt/helpers/gmaps.py output()
IP_BLOCKED = "\n[-] Your IP has been blocked by Google. Try again later.\n"
FEED = 'https://calendar.google.com/calendar/ical/someone%40gmail.com/public/basic.ics'


def traceback(last: str, frames=("ghunt/cli.py", "ghunt/modules/email.py")) -> str:
    lines = ["Traceback (most recent call last):"]
    for f in frames:
        lines.append(f'  File "/venv/lib/python3.13/site-packages/{f}", line 1, in hunt')
    lines.append(last)
    return "\n".join(lines) + "\n"


def profile_json(**changes):
    data = copy.deepcopy(fixture_json('sfp_tool_ghunt/email_skeleton.json'))
    c = data['PROFILE_CONTAINER']
    p = c['profile']
    p['personId'] = GAIA
    p['emails']['PROFILE']['value'] = changes.pop('email', 'someone@gmail.com')
    p['profileInfos']['PROFILE']['userTypes'] = ['GOOGLE_USER']
    p['inAppReachability']['PROFILE']['apps'] = ['Youtube', 'Maps']
    p['sourceIds']['PROFILE']['lastUpdated'] = '2026/11/01 10:00:00 (UTC)'
    p['profilePhotos']['PROFILE'].update({'url': 'https://lh3.googleusercontent.com/a-/photo', 'isDefault': False})
    p['coverPhotos']['PROFILE'].update({'url': '', 'isDefault': True})
    c['play_games'] = changes.pop('play_games', None)
    c['calendar'] = changes.pop('calendar', None)
    c['maps']['stats'] = changes.pop('stats', {})
    for k, v in changes.items():
        p[k] = v
    return data


class FakeGhunt:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append({'argv': list(argv), 'kwargs': kwargs})
        r = self.responses.pop(0) if self.responses else {'rc': 0, 'stdout': BANNER + NOT_FOUND}
        if r.get('raises'):
            raise r['raises']
        out = argv[argv.index('--json') + 1]
        if 'json' in r:
            Path(out).write_text(r['json'] if isinstance(r['json'], str) else json.dumps(r['json']), encoding='utf-8')
        return subprocess.CompletedProcess(argv, r.get('rc', 0), stdout=r.get('stdout', BANNER), stderr=r.get('stderr', ''))


class TestModuleToolGhunt(unittest.TestCase):

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        root = Path(self._dir.name)
        self.exe = str(root / 'ghunt')
        Path(self.exe).write_text("#!/nonexistent/python\nraise SystemExit('not for running')\n")
        os.chmod(self.exe, os.stat(self.exe).st_mode | stat.S_IXUSR)
        self.home = str(root / 'home')
        self.creds = Path(self.home, '.malfrats', 'ghunt', 'creds.m')
        self.creds.parent.mkdir(parents=True)
        self.creds.write_text('')  # contents are irrelevant: the module must never read them

    def harness(self, target='someone@gmail.com', target_type='EMAILADDR', **kw):
        opts = {'ghunt_path': self.exe, 'ghunt_home': self.home, 'delay': 0, '_socks1type': ''}
        opts.update(kw)
        return ModuleHarness(sfp_tool_ghunt, self.default_options, opts=opts,
                             target_value=target, target_type=target_type)

    def run_with(self, h, fake, event_type='EMAILADDR', data='someone@gmail.com'):
        with mock.patch('modules.sfp_tool_ghunt.subprocess.run', side_effect=fake) as run:
            events = h.run(event_type, data)
        return events, run

    # ---- meta ----

    def test_opts_and_meta(self):
        module = sfp_tool_ghunt()
        self.assertEqual(set(module.opts), set(module.optdescs))
        self.assertEqual(['Investigate'], module.meta['useCases'])
        self.assertIn('tool', module.meta['flags'])
        self.assertEqual(['EMAILADDR', 'LINKED_URL_EXTERNAL'], module.watchedEvents())

    def test_setup_spawns_no_process(self):
        with mock.patch('modules.sfp_tool_ghunt.subprocess.run') as run:
            with self.harness():
                pass
        run.assert_not_called()

    # ---- session handling ----

    def test_missing_session_file_stops_before_running(self):
        self.creds.unlink()
        with self.harness() as h:
            with mock.patch.object(h.module, 'error') as error:
                _, run = self.run_with(h, FakeGhunt())
            run.assert_not_called()
            self.assertTrue(h.module.errorState)
            self.assertIn('ghunt login', error.call_args.args[0])
            self.assertIn(self.home, error.call_args.args[0])

    def test_missing_or_blank_tool_path(self):
        for path in ('', '/nonexistent/ghunt'):
            with self.subTest(path=path):
                with self.harness(ghunt_path=path) as h:
                    _, run = self.run_with(h, FakeGhunt())
                    run.assert_not_called()
                    self.assertTrue(h.module.errorState)

    def test_no_session_traceback_sets_error_state(self):
        fake = FakeGhunt({'rc': 1, 'stdout': BANNER, 'stderr': fixture_text('sfp_tool_ghunt/email_no_session.stderr.txt')})
        with self.harness() as h:
            with mock.patch.object(h.module, 'error') as error:
                self.run_with(h, fake)
            self.assertTrue(h.module.errorState)
            self.assertIn('ghunt login', error.call_args.args[0])
            self.assertEqual([], h.events)
            # Nothing more runs once the session is known to be bad
            _, run = self.run_with(h, FakeGhunt(), data='other@gmail.com')
            run.assert_not_called()

    def test_corrupt_session_traceback_sets_error_state(self):
        fake = FakeGhunt({'rc': 1, 'stdout': BANNER, 'stderr': fixture_text('sfp_tool_ghunt/email_corrupt_session.stderr.txt')})
        with self.harness() as h:
            self.run_with(h, fake)
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.events)

    def test_expired_session_sets_error_state(self):
        # source-derived: ghunt/helpers/auth.py raises GHuntLoginError("[-] Not logged in.")
        stderr = traceback('ghunt.errors.GHuntLoginError: [-] Not logged in.', ('ghunt/helpers/auth.py',))
        with self.harness() as h:
            with mock.patch.object(h.module, 'error') as error:
                self.run_with(h, FakeGhunt({'rc': 1, 'stderr': stderr}))
            self.assertTrue(h.module.errorState)
            self.assertIn('expired or revoked', error.call_args.args[0])

    def test_pypi_build_name_error_gives_install_hint(self):
        stderr = traceback("NameError: name 'photos' is not defined")
        with self.harness() as h:
            with mock.patch.object(h.module, 'error') as error:
                self.run_with(h, FakeGhunt({'rc': 1, 'stderr': stderr}))
            self.assertTrue(h.module.errorState)
            self.assertIn('git master', error.call_args.args[0])

    def test_unreachable_version_check(self):
        stderr = traceback('httpx.ConnectError: [Errno -3] Temporary failure in name resolution',
                           ('ghunt/cli.py', 'ghunt/helpers/utils.py", line 151, in check_new_version'))
        with self.harness() as h:
            with mock.patch.object(h.module, 'error') as error:
                self.run_with(h, FakeGhunt({'rc': 1, 'stderr': stderr}))
            self.assertTrue(h.module.errorState)
            self.assertIn('raw.githubusercontent.com', error.call_args.args[0])

    def test_session_file_is_never_opened(self):
        real_open = builtins.open
        opened = []

        def spy(file, *a, **kw):
            opened.append(str(file))
            return real_open(file, *a, **kw)

        with self.harness() as h:
            with mock.patch('builtins.open', side_effect=spy):
                self.run_with(h, FakeGhunt({'json': profile_json()}))
            self.assertTrue(h.events)
        self.assertFalse([p for p in opened if 'creds.m' in p or '.malfrats' in p])

    # ---- not found and other soft failures ----

    def test_not_found_variants_produce_nothing(self):
        cases = [
            {'rc': 0, 'stdout': BANNER + NOT_FOUND},                # git master: print + exit()
            {'rc': 1, 'stdout': BANNER, 'stderr': NOT_FOUND},       # PyPI 2.3.4: exit("...")
            {'rc': 0, 'stdout': BANNER + NOT_PUBLIC},
        ]
        for case in cases:
            with self.subTest(case=case.get('stderr') or case['stdout'][-40:]):
                with self.harness() as h:
                    with mock.patch.object(h.module, 'error') as error:
                        self.run_with(h, FakeGhunt(case))
                    self.assertEqual([], h.events)
                    self.assertFalse(h.module.errorState)
                    error.assert_not_called()

    def test_timeout_is_not_fatal(self):
        with self.harness() as h:
            self.run_with(h, FakeGhunt({'raises': subprocess.TimeoutExpired(['ghunt'], 180)}))
            self.assertEqual([], h.events)
            self.assertFalse(h.module.errorState)

    def test_unknown_failure_logs_last_line(self):
        with self.harness() as h:
            with mock.patch.object(h.module, 'error') as error:
                self.run_with(h, FakeGhunt({'rc': 1, 'stderr': traceback('KeyError: 16')}))
            self.assertFalse(h.module.errorState)
            self.assertIn('KeyError: 16', error.call_args.args[0])

    def test_missing_or_malformed_json(self):
        for resp in ({'rc': 0}, {'rc': 0, 'json': '{"PROFILE_CONTAINER": '}, {'rc': 0, 'json': '[1, 2]'}):
            with self.subTest(resp=resp):
                with self.harness() as h:
                    with mock.patch.object(h.module, 'error') as error:
                        self.run_with(h, FakeGhunt(resp))
                    self.assertEqual([], h.events)
                    error.assert_called_once()
                    self.assertFalse(h.module.errorState)

    def test_bad_gaia_id_is_rejected(self):
        data = profile_json()
        data['PROFILE_CONTAINER']['profile']['personId'] = '../../etc'
        with self.harness() as h:
            self.run_with(h, FakeGhunt({'json': data}))
            self.assertEqual([], h.events)

    def test_ip_block_still_parses(self):
        with self.harness() as h:
            with mock.patch.object(h.module, 'info') as info:
                self.run_with(h, FakeGhunt({'stdout': BANNER + IP_BLOCKED, 'json': profile_json()}))
            self.assertEqual(1, len(h.data('ACCOUNT_EXTERNAL_OWNED')))
            self.assertTrue(any('blocked by Google' in c.args[0] for c in info.call_args_list))

    # ---- success mapping ----

    def test_profile_maps_to_account_and_raw(self):
        with self.harness() as h:
            self.run_with(h, FakeGhunt({'json': profile_json()}))

            self.assertEqual([f"Google (Category: account)\n<SFURL>https://www.google.com/maps/contrib/{GAIA}</SFURL>"],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            acc = h.emitted('ACCOUNT_EXTERNAL_OWNED')[0]
            self.assertEqual('EMAILADDR', acc.sourceEvent.eventType)
            summary, full = h.data('RAW_RIR_DATA')
            self.assertEqual([
                f"Google Gaia ID: {GAIA}",
                "Google user types: GOOGLE_USER",
                "Google services: Youtube, Maps",
                "Last profile edit: 2026/11/01 10:00:00 (UTC)",
                "Custom profile photo: https://lh3.googleusercontent.com/a-/photo",
            ], summary.splitlines())
            self.assertEqual(GAIA, json.loads(full)['profile']['personId'])
            for raw in h.emitted('RAW_RIR_DATA'):
                self.assertIs(acc, raw.sourceEvent)
            self.assertEqual([], h.data('HUMAN_NAME'))
            self.assertEqual([], h.data('USERNAME'))
            self.assertEqual([], h.data('EMAILADDR'))
            self.assertEqual([], h.data('GEOINFO'))

    def test_contact_container_names_are_never_used(self):
        data = profile_json()
        data['PROFILE_CONTAINER']['profile']['names'] = {'PROFILE': {'fullname': '', 'firstName': '', 'lastName': ''},
                                                         'CONTACT': {'fullname': 'From Operator Contacts', 'firstName': 'From', 'lastName': 'Contacts'}}
        with self.harness() as h:
            self.run_with(h, FakeGhunt({'json': data}))
            self.assertEqual([], h.data('HUMAN_NAME'))
            self.assertFalse([d for d in h.data('RAW_RIR_DATA') if 'From Operator Contacts' in d or 'CONTACT' in d])
            full = json.loads(h.data('RAW_RIR_DATA')[-1])
            self.assertEqual(['PROFILE'], list(full['profile']['names']))

    def test_different_profile_email_is_reported(self):
        with self.harness() as h:
            self.run_with(h, FakeGhunt({'json': profile_json(email='someone.alias@googlemail.com')}))
            self.assertEqual(['someone.alias@googlemail.com'], h.data('EMAILADDR'))

    @staticmethod
    def calendar_data():
        # Two events as GHunt reads them with the operator's session: one the public feed
        # (calendar_public_holidays.ics) shows, and one it does not (a calendar published as
        # free/busy only, or an event only a share with the operator's account reveals).
        skeleton = fixture_json('sfp_tool_ghunt/email_skeleton.json')['PROFILE_CONTAINER']
        play = copy.deepcopy(skeleton['play_games'])
        play['profile'].update({'gamertag': 'SpiderPlayer', 'display_name': 'SpiderPlayer', 'id': 'g1234567890'})
        play['profile']['last_played_app']['app_name'] = 'Example Game'
        calendar = copy.deepcopy(skeleton['calendar'])
        shown, hidden = calendar['events']['items'][0], copy.deepcopy(calendar['events']['items'][0])
        shown.update({'summary': 'Martin Luther King Jr. Day', 'location': 'Washington, D.C.',
                      'description': 'free text from an invitee'})
        shown['start']['date_time'] = '2021/01/18 00:00:00 (UTC)'
        hidden.update({'summary': 'Meetup', 'location': 'Istanbul, Turkey', 'description': 'free text from an invitee'})
        hidden['start']['date_time'] = '2026/12/01 18:00:00 (UTC)'
        calendar['events']['items'].append(hidden)
        return profile_json(play_games=play, calendar=calendar, stats={'Reviews': 3, 'Ratings': 5, 'Photos': 0})

    @staticmethod
    def open_feed(h, text=None):
        h.route('^' + re.escape(FEED) + '$', text=text or fixture_text('sfp_tool_ghunt/calendar_public_holidays.ics'),
                headers={'content-type': 'text/calendar; charset=utf-8'}, method='GET')

    @staticmethod
    def feed_with_location():
        # Derived from the real feed: the event also shows a location, and its title is folded
        # across two lines and its location escaped as RFC 5545 has them.
        # (fixture_text reads the file's CRLF line ends as "\n"; test_public_feed_values has CRLF.)
        feed = fixture_text('sfp_tool_ghunt/calendar_public_holidays.ics')
        assert 'SUMMARY:Martin Luther King Jr. Day\n' in feed
        return feed.replace('SUMMARY:Martin Luther King Jr. Day\n',
                            'SUMMARY;LANGUAGE=en:Martin Luther King\n  Jr. Day\nLOCATION:Washington\\, D.C.\n')

    def test_play_games_maps_and_calendar(self):
        data = self.calendar_data()

        with self.harness(calendar_locations=True) as h:
            self.open_feed(h)
            self.run_with(h, FakeGhunt({'json': data}))
            # One plain GET of the public feed, with no session, decides that the calendar is public.
            self.assertEqual([FEED], h.urls())
            self.assertIsNone(h.requests[0].get('cookies'))
            self.assertIsNone(h.requests[0].get('postData'))
            self.assertEqual([], h.data('USERNAME'))
            self.assertEqual([
                f"Google (Category: account)\n<SFURL>https://www.google.com/maps/contrib/{GAIA}</SFURL>",
                f"Google Calendar (public) (Category: calendar)\n<SFURL>{FEED}</SFURL>",
            ], h.data('ACCOUNT_EXTERNAL_OWNED'))
            raws = h.data('RAW_RIR_DATA')
            summary = raws[0].splitlines()
            self.assertIn("Google Maps contributions: Reviews=3 Ratings=5 Photos=0", summary)
            self.assertIn("Google Play Games player (first search hit, unconfirmed): SpiderPlayer (player id g1234567890), "
                          "1 games, 1 achievements, last played Example Game", summary)
            # Only what the public feed shows: the event it lists, without the location it does not
            # show, and nothing of the event only the operator's session could read.
            self.assertIn("Public Google Calendar events:\n2021/01/18 00:00:00 (UTC) Martin Luther King Jr. Day", raws)
            self.assertEqual([], h.data('GEOINFO'))
            self.assertFalse([r for r in raws if 'Meetup' in r or 'Istanbul' in r or 'Washington' in r or 'invitee' in r])
            full = json.loads(raws[-1])
            self.assertEqual(['Martin Luther King Jr. Day'], [i['summary'] for i in full['calendar']['events']['items']])
            self.assertNotIn('description', full['calendar']['events']['items'][0])
            self.assertNotIn('location', full['calendar']['events']['items'][0])

        with self.harness(play_games_username=True, calendar_locations=True) as h:
            self.open_feed(h, self.feed_with_location())
            self.run_with(h, FakeGhunt({'json': data}))
            self.assertEqual(['SpiderPlayer'], h.data('USERNAME'))
            # The feed shows this location, so it is reported; Istanbul still is not.
            self.assertEqual(['Washington, D.C.'], h.data('GEOINFO'))
            full = json.loads(h.data('RAW_RIR_DATA')[-1])
            self.assertEqual([('Martin Luther King Jr. Day', 'Washington, D.C.')],
                             [(i['summary'], i['location']) for i in full['calendar']['events']['items']])

    def test_public_feed_values(self):
        self.assertEqual(({'Martin Luther King Jr. Day'}, set()),
                         sfp_tool_ghunt.feedEventValues(fixture_text('sfp_tool_ghunt/calendar_public_holidays.ics')))
        self.assertEqual(({'Martin Luther King Jr. Day'}, {'Washington, D.C.'}),
                         sfp_tool_ghunt.feedEventValues(self.feed_with_location()))
        # Quoted parameters, escaped newlines and an alarm inside the event (whose SUMMARY is not the event's).
        feed = ('BEGIN:VCALENDAR\r\nX-WR-CALNAME:Not an event\r\nBEGIN:VEVENT\r\n'
                'SUMMARY;ALTREP="https://example.org/a:b":Planning\\; day one\\nand two\r\n'
                'BEGIN:VALARM\r\nSUMMARY:Reminder\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n')
        self.assertEqual(({'Planning; day one and two'}, set()), sfp_tool_ghunt.feedEventValues(feed))
        self.assertEqual((set(), set()), sfp_tool_ghunt.feedEventValues(''))

    def test_calendar_readable_only_with_the_session_is_not_called_public(self):
        # GHunt reads the calendar with the operator's Google session; when the public feed is
        # closed (Google's 404 page), unreachable, or answers with something that is not iCalendar,
        # the calendar may be shared only with the operator's account. It is noted as readable
        # with the session, and none of its events reach the scan data.
        cases = {
            'closed': dict(text=fixture_text('sfp_tool_ghunt/calendar_closed_404.html'), code=404,
                           headers={'content-type': 'text/html; charset=utf-8'}),
            'login page': dict(text='<html><title>Google Calendar - Sign in</title></html>',
                               headers={'content-type': 'text/html; charset=utf-8'}),
            'unreachable': None,
        }
        for case, reply in cases.items():
            with self.subTest(case=case), self.harness(calendar_locations=True) as h:
                if reply:
                    h.route('^' + re.escape(FEED) + '$', method='GET', **reply)
                self.run_with(h, FakeGhunt({'json': self.calendar_data()}))
                self.assertEqual([FEED], h.urls())
                self.assertEqual([f"Google (Category: account)\n<SFURL>https://www.google.com/maps/contrib/{GAIA}</SFURL>"],
                                 h.data('ACCOUNT_EXTERNAL_OWNED'))
                self.assertEqual([], h.data('GEOINFO'))
                raws = h.data('RAW_RIR_DATA')
                self.assertIn("Google Calendar of someone@gmail.com: readable with the operator's Google session but not "
                              "public (its public iCal feed is closed), so its events are not kept.", raws)
                self.assertFalse([r for r in raws if 'Meetup' in r or 'Istanbul' in r or 'Public Google Calendar' in r])
                self.assertNotIn('calendar', json.loads(raws[-1]))
                acc = h.emitted('ACCOUNT_EXTERNAL_OWNED')[0]
                self.assertTrue(all(e.sourceEvent is acc for e in h.emitted('RAW_RIR_DATA')))

    def test_no_calendar_means_no_feed_request(self):
        with self.harness() as h:
            self.run_with(h, FakeGhunt({'json': profile_json()}))
            self.assertEqual([], h.requests)
            self.assertFalse([r for r in h.data('RAW_RIR_DATA') if 'Calendar' in r])

    # ---- invocation contract and input filters ----

    def test_argv_env_and_stdin(self):
        with self.harness() as h:
            fake = FakeGhunt({'json': profile_json()})
            self.run_with(h, fake)
            call = fake.calls[0]
            argv, kw = call['argv'], call['kwargs']
            self.assertEqual([self.exe, 'email', 'someone@gmail.com', '--json'], argv[:4])
            self.assertEqual(os.path.join(kw['cwd'], 'out.json'), argv[4])
            self.assertEqual(5, len(argv))
            self.assertNotIn('login', argv)
            self.assertIs(subprocess.DEVNULL, kw['stdin'])
            self.assertEqual(self.home, kw['env']['HOME'])
            self.assertEqual('dumb', kw['env']['TERM'])
            self.assertNotIn('HTTPS_PROXY', kw['env'])
            self.assertEqual(180, kw['timeout'])
            self.assertNotIn('shell', kw)
            # GHunt prints emoji: decoded as UTF-8 with replacement, never with SpiderFoot's locale
            self.assertEqual(('utf-8', 'replace'), (kw['encoding'], kw['errors']))
            self.assertNotIn('text', kw)
            self.assertFalse(os.path.exists(kw['cwd']))

    def test_gmail_only_dedupe_and_max_lookups(self):
        with self.harness(max_lookups=2) as h:
            fake = FakeGhunt()
            with mock.patch('modules.sfp_tool_ghunt.subprocess.run', side_effect=fake):
                for addr in ('x@spiderfoot.net', 'One@gmail.com', 'one@gmail.com', 'two@googlemail.com',
                             'three@gmail.com', '-x@gmail.com', 'not-an-email'):
                    h.run('EMAILADDR', addr)
            self.assertEqual(['one@gmail.com', 'two@googlemail.com'], [c['argv'][2] for c in fake.calls])

    def test_any_domain_when_gmail_only_is_off(self):
        with self.harness(gmail_only=False) as h:
            fake = FakeGhunt()
            self.run_with(h, fake, data='x@spiderfoot.net')
            self.assertEqual('x@spiderfoot.net', fake.calls[0]['argv'][2])

    def test_delay_between_runs(self):
        with self.harness(delay=5) as h, mock.patch('modules.sfp_tool_ghunt._LAST_RUN', [0.0]):
            with mock.patch('modules.sfp_tool_ghunt.time.sleep') as sleep, \
                    mock.patch('modules.sfp_tool_ghunt.subprocess.run', side_effect=FakeGhunt()):
                h.run('EMAILADDR', 'one@gmail.com')
                sleep.assert_not_called()
                h.run('EMAILADDR', 'two@gmail.com')
            sleep.assert_called_once()
            self.assertGreater(sleep.call_args.args[0], 4)

    def test_delay_applies_across_scans(self):
        # Two scans share one Google session, so the second scan's first run waits too.
        with mock.patch('modules.sfp_tool_ghunt._LAST_RUN', [0.0]), \
                mock.patch('modules.sfp_tool_ghunt.time.sleep') as sleep, \
                mock.patch('modules.sfp_tool_ghunt.subprocess.run', side_effect=FakeGhunt()):
            with self.harness(delay=5) as first:
                first.run('EMAILADDR', 'one@gmail.com')
            sleep.assert_not_called()
            with self.harness(delay=5) as second:
                second.run('EMAILADDR', 'two@gmail.com')
            sleep.assert_called_once()

    def test_http_proxy_is_passed_in_the_environment(self):
        with self.harness(_socks1type='HTTP', _socks2addr='10.0.0.1', _socks3port='8080') as h:
            fake = FakeGhunt()
            self.run_with(h, fake)
            self.assertEqual('http://10.0.0.1:8080', fake.calls[0]['kwargs']['env']['HTTPS_PROXY'])

    def test_socks_proxy_refuses_unless_bypass_allowed(self):
        with self.harness(_socks1type='TOR', _socks2addr='127.0.0.1', _socks3port='9050') as h:
            _, run = self.run_with(h, FakeGhunt())
            run.assert_not_called()
            self.assertTrue(h.module.errorState)
        with self.harness(_socks1type='TOR', _socks2addr='127.0.0.1', _socks3port='9050', allow_proxy_bypass=True) as h:
            fake = FakeGhunt()
            self.run_with(h, fake)
            self.assertEqual(1, len(fake.calls))
            self.assertNotIn('HTTPS_PROXY', fake.calls[0]['kwargs']['env'])

    # ---- Drive links ----

    DOC = 'https://docs.google.com/document/d/1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE/edit'

    def test_drive_links_are_ignored_by_default(self):
        with self.harness() as h:
            _, run = self.run_with(h, FakeGhunt(), 'LINKED_URL_EXTERNAL', self.DOC)
            run.assert_not_called()

    def test_drive_link_lookup(self):
        drive = copy.deepcopy(fixture_json('sfp_tool_ghunt/drive_skeleton.json'))
        drive['file']['id'] = '1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE'
        drive['users'] = [
            dict(drive['users'][0], gaia_id=GAIA, name='Example Owner', email_address='owner@spiderfoot.net', role='owner'),
            dict(drive['users'][0], gaia_id='', name='Mononym', email_address='', role='reader'),
        ]
        with self.harness(drive_links=True) as h:
            fake = FakeGhunt({'json': drive})
            for url in (self.DOC, 'https://www.example.com/d/1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789'):
                self.run_with(h, fake, 'LINKED_URL_EXTERNAL', url)
            self.assertEqual(1, len(fake.calls))
            self.assertEqual([self.exe, 'drive', '1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE', '--json'],
                             fake.calls[0]['argv'][:4])
            self.assertEqual(['owner@spiderfoot.net'], h.data('EMAILADDR'))
            self.assertEqual(['Example Owner'], h.data('HUMAN_NAME'))
            raws = h.data('RAW_RIR_DATA')
            self.assertIn('Possible full name: Mononym', raws)
            self.assertIn(f"Google Drive file 1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE user: role owner, "
                          f"Gaia ID {GAIA}, email owner@spiderfoot.net", raws)

    def test_drive_ids_starting_with_a_dash_are_ignored(self):
        # GHunt's argparse would read "-..." as an option, not a file ID.
        with self.harness(drive_links=True) as h:
            for url in ('https://drive.google.com/file/d/-AbCdEfGhIjKlMnOpQrStUvWxYz012345/view',
                        'https://drive.google.com/open?id=--json1234567890123456789'):
                _, run = self.run_with(h, FakeGhunt(), 'LINKED_URL_EXTERNAL', url)
                run.assert_not_called()

    def test_drive_never_reports_the_operator(self):
        # The skeleton layout with the operator (whose session GHunt uses) holding
        # a direct permission, being the last modifier, and commenting.
        file_id = '1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE'
        drive = copy.deepcopy(fixture_json('sfp_tool_ghunt/drive_skeleton.json'))
        template = drive['users'][0]
        f = drive['file']
        f['id'] = file_id
        f['user_permission'].update({'id': '0987654321', 'role': 'writer', 'type': 'user',
                                     'email_address': 'operator@gmail.com', 'name': 'Operator Person'})
        f['last_modifying_user'].update({'id': '555555555555555555555', 'display_name': 'Operator Person',
                                         'email_address_from_account': 'operator@gmail.com',
                                         'is_authenticated_user': True})
        f['last_viewed_by_me_date'] = '2026-11-29T07:00:00Z'
        drive['users'] = [
            dict(template, gaia_id=GAIA, name='Example Owner', email_address='owner@spiderfoot.net', role='owner'),
            dict(template, gaia_id='555555555555555555555', name='Operator Person',
                 email_address='operator@gmail.com', role='writer', is_last_modifying_user=True),
        ]
        drive['comments'] = {'kind': 'drive#commentList', 'self_link': '', 'items': [{
            'comment_id': 'c1', 'content': 'private remark', 'html_content': '<p>private remark</p>',
            'context': {'type': 'text/html', 'value': 'quoted document text'},
            'author': {'display_name': 'Example Owner'},
            'replies': [{'reply_id': 'r1', 'content': 'reply text', 'html_content': 'reply text',
                         'author': {'display_name': 'Operator Person', 'is_authenticated_user': True}}],
        }]}

        with self.harness(drive_links=True) as h:
            self.run_with(h, FakeGhunt({'json': drive}), 'LINKED_URL_EXTERNAL',
                          f'https://docs.google.com/document/d/{file_id}/edit')
            self.assertEqual(['owner@spiderfoot.net'], h.data('EMAILADDR'))
            self.assertEqual(['Example Owner'], h.data('HUMAN_NAME'))
            raws = h.data('RAW_RIR_DATA')
            self.assertFalse([r for r in raws if 'operator@gmail.com' in r or 'Operator Person' in r
                              or '555555555555555555555' in r])
            full = json.loads(raws[0])
            for k in ('user_permission', 'capabilities', 'labels', 'last_viewed_by_me_date', 'last_modifying_user'):
                self.assertNotIn(k, full['file'])
            self.assertFalse([r for r in raws if 'private remark' in r or 'reply text' in r or 'quoted document' in r])
            self.assertEqual('c1', full['comments']['items'][0]['comment_id'])

        # A file the operator owns: its owner is the operator.
        drive['file']['owned_by_me'] = True
        drive['file']['user_permission'] = {}
        drive['file']['last_modifying_user']['is_authenticated_user'] = False
        drive['users'] = [dict(template, gaia_id=GAIA, name='Example Owner', email_address='owner@spiderfoot.net',
                               role='owner')]
        with self.harness(drive_links=True) as h:
            self.run_with(h, FakeGhunt({'json': drive}), 'LINKED_URL_EXTERNAL',
                          f'https://docs.google.com/document/d/{file_id}/edit')
            self.assertEqual([], h.data('EMAILADDR'))
            self.assertEqual([], h.data('HUMAN_NAME'))

    def test_drive_file_not_found(self):
        with self.harness(drive_links=True) as h:
            self.run_with(h, FakeGhunt({'rc': 0, 'stdout': BANNER + FILE_NOT_FOUND}), 'LINKED_URL_EXTERNAL',
                          'https://drive.google.com/open?id=1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789')
            self.assertEqual([], h.events)
            self.assertFalse(h.module.errorState)


if __name__ == '__main__':
    unittest.main()
