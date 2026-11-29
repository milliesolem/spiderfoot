# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_tool_ghunt
# Purpose:     SpiderFoot plug-in for using the 'GHunt' tool.
#              Tool: https://github.com/mxrch/GHunt
#
# Created:     2026-11-29
# Licence:     MIT
# -------------------------------------------------------------------------------
"""Look up public Google account data for e-mail addresses with GHunt.

GHunt (AGPL-3.0) is run only as a separately installed program; none of its
code is imported or shipped with SpiderFoot. It needs a Google session that
the operator creates themselves with ``ghunt login``. SpiderFoot never runs
``ghunt login`` and never opens, parses or copies the stored session: it only
checks that ``<home>/.malfrats/ghunt/creds.m`` exists.

Install from git master, not the PyPI 2.3.4 wheel (whose ``email --json``
crashes with a NameError before writing anything):
``pipx install git+https://github.com/mxrch/GHunt@5ee893929c51c7a8a665b199bbae04ce85a662b4``

GHunt reads the target's Google Calendar with the operator's session, so it
also finds calendars shared only with the operator's account (or the
operator's own). A calendar is reported as public, with its events, only when
its public iCal feed answers one unauthenticated GET from SpiderFoot;
otherwise the scan only notes that the operator's session can read it. Of a
public calendar, only the events whose title that feed shows are kept, and
their location only when the feed shows it too: a calendar published as
free/busy only has an open feed without titles, while GHunt, reading it with
a session it is also shared with, gets every detail.
"""

import copy
import json
import os
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import quote

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin

GMAIL_DOMAINS = {"gmail.com", "googlemail.com"}

# File IDs never start with "-"; one that did would be read by GHunt's argparse as an option.
DRIVE_RE = [
    re.compile(r"^https?://(?:drive|docs)\.google\.com/(?:[^?#]*/)?d/([A-Za-z0-9_][A-Za-z0-9_-]{19,})"),
    re.compile(r"^https?://(?:drive|docs)\.google\.com/[^#]*[?&]id=([A-Za-z0-9_][A-Za-z0-9_-]{19,})"),
]

GAIA_RE = re.compile(r"^\d{15,25}$")
GAMERTAG_RE = re.compile(r"^[A-Za-z0-9._-]{3,40}$")

EXPIRED = ("GHuntLoginError", "GHuntAndroidMasterAuthError", "GHuntAndroidAppOAuth2Error",
           "GHuntOSIDAuthError", "GHuntInsufficientCreds", "GHuntNotAuthenticated")
NOT_FOUND = ("The target wasn't found.", "does not match a public Google Account", "The file wasn't found.")

# Person fields GHunt keys by container ("PROFILE", "CONTACT", ...); only PROFILE is the target's public profile.
CONTAINER_SECTIONS = ("sourceIds", "emails", "names", "profileInfos", "profilePhotos", "coverPhotos", "inAppReachability")

# Drive fields that describe the operator's own access to a file (their
# permission, capabilities, view history), not the file's owner or users.
DRIVE_OPERATOR_FIELDS = ("user_permission", "capabilities", "labels", "last_viewed_by_me_date",
                         "marked_viewed_by_me_date", "shared_with_me_date", "recency", "recency_reason",
                         "owned_by_me", "editable", "copyable", "subscribed", "passively_subscribed",
                         "primary_sync_parent_id", "descendant_of_root", "spaces")

# iCalendar (RFC 5545): a line that starts with a space or a tab continues the one before it,
# parameter values may be quoted, and text values escape backslashes, semicolons, commas and
# newlines.
ICAL_FOLD = re.compile(r"\r?\n[ \t]")
ICAL_ESCAPE = re.compile(r"\\([\\;,nN])")

# GHunt regenerates and rewrites creds.m on every authenticated run, so only
# one GHunt process may run at a time in this SpiderFoot process. Every scan
# uses the same Google session, so the delay between runs is process-wide too.
_RUN_LOCK = threading.Lock()
_LAST_RUN = [0.0]


class sfp_tool_ghunt(SpiderFootPlugin):

    meta = {
        'name': "Tool - GHunt",
        'summary': "Look up public Google account data for email addresses with the operator's own GHunt session.",
        'flags': ["tool", "slow"],
        'useCases': ["Investigate"],
        'categories': ["Social Media"],
        'toolDetails': {
            'name': "GHunt",
            'description': "AGPL-3.0 Google account OSINT framework by mxrch. Install it separately from git master "
            "(not the PyPI 2.3.4 wheel) and run `ghunt login` yourself; SpiderFoot only calls `ghunt email` "
            "(and, opt-in, `ghunt drive`) and never touches the stored session.",
            'website': "https://github.com/mxrch/GHunt",
            'repository': "https://github.com/mxrch/GHunt"
        },
    }

    opts = {
        'ghunt_path': "",
        'ghunt_home': "",
        'gmail_only': True,
        'max_lookups': 10,
        'delay': 5,
        'run_timeout': 180,
        'drive_links': False,
        'play_games_username': False,
        'calendar_locations': False,
        'allow_proxy_bypass': False,
    }

    optdescs = {
        'ghunt_path': "Path to the ghunt executable, installed from git master 5ee8939 (not PyPI 2.3.4). Must be set.",
        'ghunt_home': "HOME directory whose .malfrats/ghunt/creds.m was created by you running `ghunt login`. Blank means SpiderFoot's own HOME.",
        'gmail_only': "Only look up gmail.com and googlemail.com addresses.",
        'max_lookups': "Maximum GHunt lookups per scan (each one uses your Google session).",
        'delay': "Seconds to wait between GHunt runs (across all running scans, which share your session).",
        'run_timeout': "Seconds to allow each GHunt run.",
        'drive_links': "Also run `ghunt drive` on Google Drive or Docs links found in the scan.",
        'play_games_username': "Report the Play Games gamertag as a USERNAME. GHunt takes the first Play Games search hit, so this is a candidate, not a confirmed link.",
        'calendar_locations': "Report locations of public calendar events as GEOINFO (only for calendars whose public iCal feed is open, and only locations that feed shows).",
        'allow_proxy_bypass': "GHunt can only use an HTTP proxy. When SpiderFoot is set to a SOCKS or TOR proxy, run GHunt without it instead of refusing to run.",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.checked = False
        self.lookups = 0
        self.__dataSource__ = "Google"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["EMAILADDR", "LINKED_URL_EXTERNAL"]

    def producedEvents(self):
        return ["ACCOUNT_EXTERNAL_OWNED", "RAW_RIR_DATA", "EMAILADDR", "HUMAN_NAME", "USERNAME", "GEOINFO"]

    # ---- checks ----

    def home(self) -> str:
        return str(self.opts.get('ghunt_home') or '').strip() or os.path.expanduser('~')

    def firstRun(self) -> bool:
        exe = str(self.opts.get('ghunt_path') or '').strip()
        if not exe:
            self.error("You enabled sfp_tool_ghunt but did not set a path to the tool!")
            return False
        if not os.path.isfile(exe) or not os.access(exe, os.X_OK):
            self.error(f"GHunt executable not found or not executable: {exe}")
            return False
        home = self.home()
        # Existence check only: the session file is never opened.
        if not Path(home, '.malfrats', 'ghunt', 'creds.m').is_file():
            self.error(f"GHunt has no stored session: run `ghunt login` yourself as the user whose HOME is {home}")
            return False
        self.exe = exe
        self.proxy = self.proxyEnv()
        return self.proxy is not False

    def proxyEnv(self):
        ptype = str(self.opts.get('_socks1type') or '').upper()
        if not ptype:
            return {}
        host = str(self.opts.get('_socks2addr') or '').strip()
        port = str(self.opts.get('_socks3port') or '').strip()
        if ptype == 'HTTP' and host and port.isdigit():
            auth = ''
            if self.opts.get('_socks4user'):
                auth = f"{quote(str(self.opts['_socks4user']), safe='')}:{quote(str(self.opts.get('_socks5pwd') or ''), safe='')}@"
            url = f"http://{auth}{host}:{port}"
            return {'HTTPS_PROXY': url, 'HTTP_PROXY': url}
        if self.opts['allow_proxy_bypass']:
            self.info(f"GHunt cannot use SpiderFoot's {ptype} proxy; running it without a proxy (allow_proxy_bypass).")
            return {}
        self.error(f"GHunt cannot use SpiderFoot's {ptype} proxy (HTTP proxies only); refusing to run. "
                   "Enable allow_proxy_bypass to run it without the proxy.")
        return False

    # ---- running ----

    def run(self, argv_tail: list):
        """Run GHunt; returns (returncode, stdout, stderr, json or None), or None on timeout."""
        with tempfile.TemporaryDirectory(prefix='sf-ghunt-') as tmp:
            out = os.path.join(tmp, 'out.json')
            argv = [self.exe] + argv_tail + ['--json', out]
            env = {
                'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
                'HOME': self.home(),
                'LANG': 'C.UTF-8',
                'PYTHONIOENCODING': 'utf-8',
                'NO_COLOR': '1',
                'COLUMNS': '200',
                'TERM': 'dumb',
            }
            for key in ('SSL_CERT_FILE', 'SSL_CERT_DIR'):
                if os.environ.get(key):
                    env[key] = os.environ[key]
            env.update(self.proxy)

            with _RUN_LOCK:
                wait = float(self.opts['delay']) - (time.monotonic() - _LAST_RUN[0])
                if _LAST_RUN[0] and wait > 0:
                    time.sleep(wait)
                try:
                    # GHunt prints emoji: decode as UTF-8 whatever SpiderFoot's locale is.
                    p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                                       encoding='utf-8', errors='replace',
                                       timeout=int(self.opts['run_timeout']), cwd=tmp, env=env)
                finally:
                    _LAST_RUN[0] = time.monotonic()

            data = None
            if os.path.isfile(out):
                try:
                    with open(out, encoding='utf-8') as f:
                        data = json.load(f)
                except (OSError, ValueError) as e:
                    self.error(f"Couldn't parse the JSON output of GHunt: {e}")
                    data = False
        return p.returncode, p.stdout or '', p.stderr or '', data

    def classify(self, rc: int, stdout: str, stderr: str):
        """Turn GHunt's exit status and output into (verdict, message)."""
        both = f"{stdout}\n{stderr}"
        if any(name in both for name in EXPIRED):
            return 'fatal', "GHunt session expired or revoked; re-run `ghunt login`."
        if "GHuntInvalidSession" in both or "ghunt login" in both:
            return 'fatal', f"GHunt has no valid stored session: run `ghunt login` yourself as the user whose HOME is {self.home()}"
        if re.search(r"NameError: name '(?:photos|reviews)' is not defined", both):
            return 'fatal', "PyPI GHunt 2.3.4 has a broken --json; install GHunt from git master instead."
        if "check_new_version" in both and ("ConnectError" in both or "ConnectTimeout" in both):
            return 'fatal', "GHunt cannot reach raw.githubusercontent.com for its start-up version check."
        if any(s in both for s in NOT_FOUND):
            return 'notfound', None
        if rc != 0:
            lines = [ln for ln in stderr.splitlines() if ln.strip()] or [ln for ln in stdout.splitlines() if ln.strip()]
            return 'failed', f"GHunt failed (exit {rc}): {lines[-1] if lines else 'no output'}"
        return 'ok', None

    def lookup(self, event, argv_tail: list, what: str):
        try:
            rc, stdout, stderr, data = self.run(argv_tail)
        except subprocess.TimeoutExpired:
            self.info(f"GHunt timed out on {what}.")
            return None
        except OSError as e:
            self.error(f"Unable to run GHunt: {e}")
            self.errorState = True
            return None

        verdict, message = self.classify(rc, stdout, stderr)
        if verdict == 'fatal':
            self.error(message)
            self.errorState = True
            return None
        if verdict == 'notfound':
            self.debug(f"GHunt found no public Google data for {what}.")
            return None
        if verdict == 'failed':
            self.error(message)
            return None
        if "Your IP has been blocked by Google" in f"{stdout}\n{stderr}":
            self.info("GHunt reports this IP is blocked by Google; Maps statistics are missing.")
        if data is None:
            self.error(f"GHunt wrote no JSON output for {what}.")
            return None
        if not isinstance(data, dict):
            if data is not False:
                self.error(f"Unexpected GHunt output for {what}.")
            return None
        return data

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if eventName == "EMAILADDR":
            if srcModuleName == self.__name__:
                return
            target = eventData.strip().lower()
            if not SpiderFootHelpers.validEmail(target) or target.startswith('-'):
                self.debug(f"Skipping invalid e-mail address: {eventData}")
                return
            if self.opts['gmail_only'] and target.rsplit('@', 1)[-1] not in GMAIL_DOMAINS:
                self.debug(f"Skipping non-Gmail address {target} (gmail_only).")
                return
            argv_tail = ['email', target]
        elif eventName == "LINKED_URL_EXTERNAL":
            if not self.opts['drive_links']:
                return
            target = next((m.group(1) for r in DRIVE_RE if (m := r.match(eventData.strip()))), None)
            if not target:
                return
            argv_tail = ['drive', target]
        else:
            return

        key = f"{argv_tail[0]}:{target}"
        if key in self.results:
            self.debug(f"Skipping {target} as already looked up.")
            return
        self.results[key] = True

        if self.lookups >= int(self.opts['max_lookups']):
            self.debug(f"Reached max_lookups, skipping {target}.")
            return

        if not self.checked:
            self.checked = True
            if not self.firstRun():
                self.errorState = True
                return

        self.lookups += 1
        data = self.lookup(event, argv_tail, target)
        if not data:
            return
        if argv_tail[0] == 'email':
            self.mapEmail(event, target, data)
        else:
            self.mapDrive(event, target, data)

    # ---- mapping ----

    def emitRaw(self, data, parent):
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", data, self.__name__, parent))

    @staticmethod
    def calendarFeed(email: str) -> str:
        return f"https://calendar.google.com/calendar/ical/{quote(email, safe='')}/public/basic.ics"

    def publicCalendarFeed(self, email: str):
        """The address's public iCal feed, from one unauthenticated GET, or None when it is not public.

        GHunt's calendar lookup uses the operator's Google session, which can also read calendars
        shared only with that account. Google answers the public feed of any other calendar with
        a 404 page.
        """
        url = self.calendarFeed(email)
        res = self.sf.fetchUrl(url, timeout=self.opts.get('_fetchtimeout', 15),
                               useragent=self.opts.get('_useragent', 'SpiderFoot'))
        content = (res or {}).get('content') or ''
        if isinstance(content, bytes):
            content = content.decode('utf-8', errors='replace')
        public = bool(res) and res.get('code') == '200' and content.lstrip('\ufeff \r\n\t').startswith('BEGIN:VCALENDAR')
        if not public:
            self.debug(f"The public calendar feed of {email} is closed (HTTP {(res or {}).get('code')}).")
            return None
        return content

    def calendarIsPublic(self, email: str) -> bool:
        """Whether the address's calendar is public: its iCal feed answers one unauthenticated GET."""
        return self.publicCalendarFeed(email) is not None

    @staticmethod
    def calendarText(value) -> str:
        """A calendar text value with its runs of white space (newlines too) made one space."""
        return " ".join(str(value or '').split())

    @staticmethod
    def icalProperty(line: str) -> tuple:
        """Split an unfolded iCalendar line into its upper-case name and its value ((None, None) if it has none).

        The value starts after the first colon outside a quoted parameter value
        (SUMMARY;ALTREP="https://...":Title).
        """
        quoted = False
        for i, ch in enumerate(line):
            if ch == '"':
                quoted = not quoted
            elif ch == ':' and not quoted:
                return line[:i].split(';', 1)[0].strip().upper(), line[i + 1:]
        return None, None

    @classmethod
    def feedEventValues(cls, feed: str) -> tuple:
        """The event titles (SUMMARY) and locations (LOCATION) a public iCal feed shows, as two sets."""
        summaries, locations = set(), set()
        components = []
        for line in ICAL_FOLD.sub('', feed or '').splitlines():
            name, value = cls.icalProperty(line)
            if name is None:
                continue
            if name == 'BEGIN':
                components.append(value.strip().upper())
            elif name == 'END':
                if components:
                    components.pop()
            elif components[-1:] == ['VEVENT'] and name in ('SUMMARY', 'LOCATION'):
                text = cls.calendarText(ICAL_ESCAPE.sub(lambda e: ' ' if e.group(1) in 'nN' else e.group(1), value))
                if text:
                    (summaries if name == 'SUMMARY' else locations).add(text)
        return summaries, locations

    def publicEvents(self, email: str, calendar: dict, feed: str) -> list:
        """The events GHunt read that the public feed shows too, without what the feed does not show.

        GHunt reads events with the operator's session. A calendar published as free/busy only
        has an open feed whose events have no title; if it is also shared with the operator's
        account, GHunt still reads every title, location and description. So an event is kept
        only when the feed shows its title, its location only when the feed shows that too, and
        never its description (free text from other people).
        """
        summaries, locations = self.feedEventValues(feed)
        items = [i for i in ((calendar.get('events') or {}).get('items') or []) if isinstance(i, dict)]
        kept = []
        for item in items:
            if self.calendarText(item.get('summary')) not in summaries:
                continue
            item = copy.deepcopy(item)
            item.pop('description', None)
            if self.calendarText(item.get('location')) not in locations:
                item.pop('location', None)
            kept.append(item)
        if len(kept) < len(items):
            self.debug(f"Leaving out {len(items) - len(kept)} event(s) of {email}'s calendar that its public feed does not show.")
        return kept

    def mapEmail(self, event, email, data):
        container = data.get('PROFILE_CONTAINER')
        if not isinstance(container, dict) or not isinstance(container.get('profile'), dict):
            self.debug(f"GHunt returned no public profile container for {email}.")
            return
        profile = container['profile']

        def prof(section):
            value = profile.get(section)
            value = value.get('PROFILE') if isinstance(value, dict) else None
            return value if isinstance(value, dict) else {}

        gaia = str(profile.get('personId') or '')
        if not GAIA_RE.match(gaia):
            self.error(f"GHunt returned an unexpected Gaia ID for {email}.")
            return

        acc = SpiderFootEvent("ACCOUNT_EXTERNAL_OWNED",
                              f"Google (Category: account)\n<SFURL>https://www.google.com/maps/contrib/{gaia}</SFURL>",
                              self.__name__, event)
        self.notifyListeners(acc)

        lines = [f"Google Gaia ID: {gaia}"]
        user_types = [str(t) for t in prof('profileInfos').get('userTypes') or []]
        if user_types:
            lines.append(f"Google user types: {', '.join(user_types)}")
        apps = [str(a) for a in prof('inAppReachability').get('apps') or []]
        if apps:
            lines.append(f"Google services: {', '.join(apps)}")
        dynamite = (profile.get('extendedData') or {}).get('dynamiteData') or {}
        if isinstance(dynamite, dict) and dynamite.get('customerId'):
            lines.append(f"Google Workspace customer ID: {dynamite['customerId']}")
        updated = prof('sourceIds').get('lastUpdated')
        if updated:
            lines.append(f"Last profile edit: {updated}")
        photo = prof('profilePhotos')
        if photo.get('url') and photo.get('isDefault') is False:
            lines.append(f"Custom profile photo: {photo['url']}")
        cover = prof('coverPhotos')
        if cover.get('url') and cover.get('isDefault') is False:
            lines.append(f"Custom cover photo: {cover['url']}")

        stats = (container.get('maps') or {}).get('stats') or {}
        if isinstance(stats, dict) and any(isinstance(v, int) and v > 0 for v in stats.values()):
            lines.append("Google Maps contributions: " + " ".join(f"{k}={v}" for k, v in stats.items()))

        play = container.get('play_games')
        player = play.get('profile') if isinstance(play, dict) else None
        if isinstance(player, dict):
            tag = str(player.get('gamertag') or '').strip()
            label = tag or str(player.get('display_name') or '').strip()
            if label or player.get('id'):
                games = play.get('played_games') or []
                achievements = play.get('achievements') or []
                app = (player.get('last_played_app') or {}).get('app_name') or ''
                lines.append(f"Google Play Games player (first search hit, unconfirmed): {label} "
                             f"(player id {player.get('id') or 'unknown'}), {len(games)} games, "
                             f"{len(achievements)} achievements" + (f", last played {app}" if app else ''))
            if self.opts['play_games_username'] and GAMERTAG_RE.match(tag):
                self.notifyListeners(SpiderFootEvent("USERNAME", tag, self.__name__, acc))

        self.emitRaw("\n".join(lines), acc)

        found = str(prof('emails').get('value') or '').strip().lower()
        if found and found != email and SpiderFootHelpers.validEmail(found):
            self.notifyListeners(SpiderFootEvent("EMAILADDR", found, self.__name__, acc))

        calendar = container.get('calendar')
        feed = self.publicCalendarFeed(email) if isinstance(calendar, dict) else None
        public = feed is not None
        events = self.publicEvents(email, calendar, feed) if public else []
        if isinstance(calendar, dict) and not public:
            # Readable with the operator's session only: shared with their account, or their own.
            self.emitRaw(f"Google Calendar of {email}: readable with the operator's Google session but not public "
                         "(its public iCal feed is closed), so its events are not kept.", acc)
        if public:
            cal = SpiderFootEvent("ACCOUNT_EXTERNAL_OWNED",
                                  "Google Calendar (public) (Category: calendar)\n"
                                  f"<SFURL>{self.calendarFeed(email)}</SFURL>",
                                  self.__name__, event)
            self.notifyListeners(cal)
            summary = []
            for item in events[:50]:
                start = (item.get('start') or {}).get('date_time') or ''
                summary.append(f"{start} {item.get('summary') or ''}".strip())
                loc = str(item.get('location') or '').strip()
                if self.opts['calendar_locations'] and loc and len(loc) <= 200:
                    self.notifyListeners(SpiderFootEvent("GEOINFO", loc, self.__name__, cal))
            if summary:
                self.emitRaw("Public Google Calendar events:\n" + "\n".join(s for s in summary if s), cal)

        # Full record, minus anything from the operator's own containers (CONTACT etc.:
        # their address book, not the target's public profile), a calendar that is not
        # public, and what the public feed of a public one does not show (see publicEvents).
        trimmed = json.loads(json.dumps(container))
        for section in CONTAINER_SECTIONS:
            value = trimmed['profile'].get(section)
            if isinstance(value, dict):
                trimmed['profile'][section] = {k: v for k, v in value.items() if k == 'PROFILE'}
        if not public:
            trimmed.pop('calendar', None)
        elif isinstance(trimmed['calendar'].get('events'), dict):
            trimmed['calendar']['events']['items'] = events
        self.emitRaw(json.dumps(trimmed, sort_keys=True, ensure_ascii=False), acc)

    @staticmethod
    def operatorIds(file) -> set:
        """Lower-cased e-mail addresses and Gaia IDs that identify the operator on this file."""
        me = set()
        if not isinstance(file, dict):
            return me

        def add(record, *keys):
            for k in keys:
                v = str(record.get(k) or '').strip().lower()
                if v:
                    me.add(v)

        own = file.get('user_permission') if isinstance(file.get('user_permission'), dict) else {}
        add(own, 'email_address', 'user_id')
        own_id = str(own.get('id') or '')
        for perm in file.get('permissions') or []:
            if isinstance(perm, dict) and own_id and str(perm.get('id') or '') == own_id:
                add(perm, 'email_address', 'user_id')
        last = file.get('last_modifying_user') if isinstance(file.get('last_modifying_user'), dict) else {}
        if last.get('is_authenticated_user') is True:
            add(last, 'email_address', 'email_address_from_account', 'id')
        return me

    def mapDrive(self, event, file_id, data):
        users = data.get('users') if isinstance(data.get('users'), list) else []
        if data.get('file') is None and not users:
            return

        # Leave out the operator: their own permission, view history and (if they
        # have direct access or own the file) their own entry in the user list.
        file = data.get('file') if isinstance(data.get('file'), dict) else None
        me = self.operatorIds(file)
        owned_by_me = bool(file and file.get('owned_by_me') is True)

        def is_me(user):
            ids = {str(user.get(k) or '').strip().lower()
                   for k in ('email_address', 'email_address_from_account', 'gaia_id', 'user_id', 'id')}
            return bool(ids & me) or (owned_by_me and user.get('role') == 'owner')

        users = [u for u in users if isinstance(u, dict) and not is_me(u)]
        trimmed = json.loads(json.dumps(data))
        trimmed['users'] = users
        if isinstance(trimmed.get('file'), dict):
            tf = trimmed['file']
            for k in DRIVE_OPERATOR_FIELDS:
                tf.pop(k, None)
            if owned_by_me:
                tf.pop('owners', None)
                tf.pop('owner_names', None)
            last = tf.get('last_modifying_user')
            if isinstance(last, dict) and (last.get('is_authenticated_user') is True or is_me(last)):
                tf.pop('last_modifying_user', None)
                tf.pop('last_modifying_user_name', None)
            for k in ('permissions', 'owners'):
                if isinstance(tf.get(k), list):
                    tf[k] = [p for p in tf[k] if not (isinstance(p, dict) and is_me(p))]
            summary = tf.get('permissions_summary')
            if isinstance(summary, dict) and isinstance(summary.get('select_permissions'), list):
                summary['select_permissions'] = [p for p in summary['select_permissions']
                                                 if not (isinstance(p, dict) and is_me(p))]
        # Comment text is free text from other people; keep authors and dates only,
        # and not even the author when that is the operator.
        comments = trimmed.get('comments') if isinstance(trimmed.get('comments'), dict) else {}
        for item in comments.get('items') or []:
            if not isinstance(item, dict):
                continue
            replies = item.get('replies') if isinstance(item.get('replies'), list) else []
            for entry in [item] + replies:
                if isinstance(entry, dict):
                    for k in ('content', 'html_content', 'context'):
                        entry.pop(k, None)
                    author = entry.get('author')
                    if isinstance(author, dict) and (author.get('is_authenticated_user') is True or is_me(author)):
                        entry['author'] = {}

        self.emitRaw(json.dumps(trimmed, sort_keys=True, ensure_ascii=False), event)
        for user in users:
            addr = str(user.get('email_address') or '').strip().lower()
            name = str(user.get('name') or '').strip()
            if addr and SpiderFootHelpers.validEmail(addr):
                self.notifyListeners(SpiderFootEvent("EMAILADDR", addr, self.__name__, event))
            if name:
                if len(name.split()) >= 2:
                    self.notifyListeners(SpiderFootEvent("HUMAN_NAME", name, self.__name__, event))
                else:
                    self.emitRaw(f"Possible full name: {name}", event)
            if user.get('gaia_id') or user.get('role'):
                self.emitRaw(f"Google Drive file {file_id} user: role {user.get('role') or 'unknown'}, "
                             f"Gaia ID {user.get('gaia_id') or 'unknown'}"
                             + (f", email {addr}" if addr else ''), event)

# End of sfp_tool_ghunt class
