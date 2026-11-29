"""Live drift checks for sfp_tool_ghunt.

Needs SF_LIVE=1 and SF_TOOL_GHUNT=<path to the ghunt executable> (installed
from git master 5ee8939). The always-on checks use an empty scratch HOME, so
GHunt fails at its session check before it contacts Google; they only reach
GitHub for GHunt's own start-up version check.

The profile check runs only when the operator also sets SF_GHUNT_HOME (a HOME
in which they ran `ghunt login` themselves) and SF_GHUNT_TEST_EMAIL (their
OWN address). Never point it at someone else's address.

The public-calendar check needs no tool or session: it asks Google's public
iCal feed, as the module does, for Google's own US holiday calendar (open) and
for a random address (closed).
"""

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import pytest

from modules.sfp_tool_ghunt import sfp_tool_ghunt
from test.live.conftest import live_fetch
from test.unit.modules.harness import ModuleHarness


def tool() -> str:
    exe = os.environ.get('SF_TOOL_GHUNT', '')
    if not exe:
        pytest.skip('SF_TOOL_GHUNT not set')
    return exe


class TestLiveGoogleCalendarFeed(unittest.TestCase):
    """The unauthenticated feed sfp_tool_ghunt asks before it calls a calendar public."""

    def check(self, address, public):
        url = sfp_tool_ghunt.calendarFeed(address)
        res = live_fetch(url)
        with ModuleHarness(sfp_tool_ghunt, self.default_options, opts={},
                           target_value=address, target_type='EMAILADDR') as h:
            h.module.sf.fetchUrl = lambda u, **kw: res if u == url else None
            self.assertEqual(public, h.module.calendarIsPublic(address), f"HTTP {res.get('code')} for {url}")
        return res

    def test_public_calendar_feed_is_open(self):
        res = self.check('en.usa#holiday@group.v.calendar.google.com', True)
        self.assertEqual('200', res['code'])
        self.assertIn('text/calendar', res['headers'].get('content-type', ''))
        # The module keeps only the events whose titles the public feed shows, so it must still
        # read those titles from Google's feed (folded lines, escapes, CRLF and all).
        summaries, _ = sfp_tool_ghunt.feedEventValues(res['content'])
        self.assertIn('Christmas Day', summaries)
        self.assertGreater(len(summaries), 10)

    def test_closed_calendar_feed_is_a_404(self):
        res = self.check('qzx7kv2wpl9m@gmail.com', False)
        self.assertEqual('404', res['code'])


class TestLiveToolGhunt(unittest.TestCase):

    def run_ghunt(self, args, home):
        with tempfile.TemporaryDirectory() as cwd:
            return subprocess.run([tool()] + args, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  timeout=120, cwd=cwd,
                                  env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': home,
                                       'PYTHONIOENCODING': 'utf-8', 'NO_COLOR': '1', 'TERM': 'dumb', 'COLUMNS': '200'})

    def test_help_lists_the_subcommands(self):
        with tempfile.TemporaryDirectory() as home:
            p = self.run_ghunt(['--help'], home)
        self.assertEqual(0, p.returncode, p.stderr[-500:])
        self.assertIn('{login,email,gaia,drive,geolocate,spiderdal}', p.stdout)
        with tempfile.TemporaryDirectory() as home:
            p = self.run_ghunt(['email', '--help'], home)
        self.assertEqual(0, p.returncode)
        self.assertRegex(p.stdout, r'--json JSON')

    def test_missing_session_is_classified_as_fatal(self):
        with tempfile.TemporaryDirectory() as home:
            p = self.run_ghunt(['email', 'nobody@example.com', '--json', os.path.join(home, 'x.json')], home)
            with ModuleHarness(sfp_tool_ghunt, self.default_options, opts={'ghunt_home': home},
                               target_value='nobody@example.com', target_type='EMAILADDR') as h:
                verdict, message = h.module.classify(p.returncode, p.stdout, p.stderr)
        self.assertEqual(1, p.returncode)
        self.assertIn('GHuntInvalidSession', p.stderr)
        self.assertEqual('fatal', verdict)
        self.assertIn('ghunt login', message)

    def test_own_profile_lookup(self):
        home = os.environ.get('SF_GHUNT_HOME', '')
        email = os.environ.get('SF_GHUNT_TEST_EMAIL', '')
        if not home or not email:
            pytest.skip('SF_GHUNT_HOME / SF_GHUNT_TEST_EMAIL (your own logged-in session and address) not set')
        self.assertTrue(Path(home, '.malfrats', 'ghunt', 'creds.m').is_file())
        with ModuleHarness(sfp_tool_ghunt, self.default_options,
                           opts={'ghunt_path': tool(), 'ghunt_home': home, 'gmail_only': False, '_socks1type': ''},
                           target_value=email, target_type='EMAILADDR') as h:
            h.run('EMAILADDR', email)
            self.assertFalse(h.module.errorState)
            accounts = h.data('ACCOUNT_EXTERNAL_OWNED')
            self.assertTrue([a for a in accounts if re.match(r'^Google \(Category: account\)\n<SFURL>https://www\.google\.com/maps/contrib/\d{15,25}</SFURL>$', a)])
            self.assertTrue([r for r in h.data('RAW_RIR_DATA') if re.match(r'^Google Gaia ID: \d{15,25}$', r.splitlines()[0])])
