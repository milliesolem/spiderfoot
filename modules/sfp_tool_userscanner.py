# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_tool_userscanner
# Purpose:     SpiderFoot plug-in for using the 'user-scanner' tool.
#              Tool: https://github.com/kaifcodec/user-scanner
#
# Created:     2026-11-29
# Licence:     MIT
# -------------------------------------------------------------------------------
"""Run a vetted subset of user-scanner's username (and, opt-in, email) checks.

user-scanner is installed separately (``pipx install user-scanner==1.5.2.6``)
and always run as a child process: importing it in-process monkey-patches
httpx for the whole interpreter, executes ~2770 third-party module files and
keeps scan settings in module globals, so two scans would collide.

Safety rules this module enforces whatever the options say:

* only modules from the vetted lists below run by default; anything else the
  operator adds must pass a read-only scan of the installed module's source
  (no browser TLS-fingerprint impersonation, no embedded client credentials,
  no adult category, and for email checks no login/sign-up/reset wording);
* email checks are off by default and can only use the vetted, read-only
  "is this address taken" endpoints, so no check can send mail to the owner;
* the tool always runs with a private config that keeps its loud-module
  prompt on (stdin is /dev/null, so loud modules are skipped), never with
  --allow-loud, --hudson (breach lookups), --cross-scan, -c or permutations.
"""

import json
import os
import re
import subprocess
import tempfile
import threading
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin

# Public profile pages and documented public APIs only, plain httpx transport
# (checked against user-scanner 1.5.2.6, git 65af5fc, 2026-11-29). riot_id is
# left out: it needs a "Name#Tag" input, which acceptUsername() never passes,
# so it could only ever report an error. mobilegta is left out too: mobilegta.net
# now redirects to gtainside.com, which gtainside already checks.
TIER_A = [
    "telegram", "youtube", "tiktok", "snapchat", "bluesky", "mastodon", "keybase", "vk", "ok",
    "pinterest", "kik", "vrchat", "signalusers", "matrix", "gravatar", "about_me", "itch_io",
    "twitchtracker", "odysee", "github", "gitlab", "roblox", "minecraft", "chess_com", "lichess",
    "osu", "speedrun", "battlenet", "monkeytype", "warframemarket", "eveonline",
    "truckersmp_user", "boardgamegeek", "online_go", "modrinth", "gtainside",
    "libertycity_ru", "blizzhackers", "dark_gaming", "warthunder", "crossout_forum",
    "forums_ageofempires_com", "hitmanforum", "habbo_com", "habbo_com_tr", "opgg_lol_tr",
    "opgg_lol_euw", "opgg_lol_na", "pardus",
]

# Unauthenticated registration-availability or internal endpoints: they say a
# name is taken but give no profile page. Opt-in only.
TIER_B = ["discord", "x", "medal"]

# Email modules that send only the address to a read-only "is it taken"
# endpoint, with no password, no login or sign-up step, no reset/OTP flow and
# no embedded client credential (static review of 1.5.2.6).
EMAIL_ALLOW = [
    "gravatar", "x", "pinterest", "plurk", "mewe", "chess_com", "huggingface", "envato",
    "howtogeek", "xda", "codecademy", "hackerrank", "myanimelist", "flipboard", "firefox",
    "anydo", "duolingo", "myfitnesspal", "fitnessblender", "nba", "emirates", "polarsteps",
    "neocities", "insightly",
]

# Never run, even when named in extra_modules.
USER_BLOCK = {
    # embedded web-app client credentials
    "twitch", "imgur",
    # browser TLS-fingerprint impersonation (bot-wall bypass) in 1.5.2.6
    "steam", "faceit", "kick", "nexusmods", "apexlegends", "playhive", "pretendo", "reddit",
    "instagram", "threads", "facebook", "tumblr", "letterboxd", "linktree", "patreon", "medium",
    "kickstarter", "rumble",
}

BLOCKED_CATEGORIES = {
    "user_scan": {"adult"},
    "email_scan": {"adult", "dating", "women_health"},
}

# Site routes that the word dictionary misses. Status-code checks answer them
# with a generic page (measured 2026-11-29: "signup" is "Found" on vk.com, whose
# /signup is a "VK | VK" page, and on Pinterest, whose /signup/ redirects home).
RESERVED_NAMES = {
    "signup", "sign-up", "sign_up", "signin", "sign-in", "sign_in", "logout", "log-out", "log_out",
    "oauth", "oauth2", "auth", "sso", "saml", "webmail", "sitemap", "favicon", "graphql", "hashtag",
    "hashtags", "wp-admin", "wp-login", "wp-json", "cgi-bin", "phpmyadmin", "xmlrpc", "api-docs",
    "swagger", "healthz",
}

RESERVED_DOMAINS = {"example.com", "example.org", "example.net"}
RESERVED_SUFFIXES = (".example", ".test", ".invalid", ".localhost")

CONFIG = {"auto_update_status": False, "auto_hudson_prompt": False, "auto_loud_single_module_prompt": True}

# Locates the installed package without importing it (find_spec on a
# top-level name runs no package code).
PROBE = ("import importlib.util as u;s=u.find_spec('user_scanner');"
         "print(s.submodule_search_locations[0] if s and s.submodule_search_locations else '')")

BYPASS_RE = re.compile(r"impersonat|curl_cffi", re.I)
CREDENTIAL_RE = re.compile(r"client[-_ ]?id|app[-_ ]?id|AIza[0-9A-Za-z_-]{20,}|api[-_]?key|authorization|bearer|password|passwd", re.I)
NOTIFY_RE = re.compile(r"reset|recover|forgot|\botp\b|magic[-_ ]?link|send[-_ ]?code|verification[-_ ]?code|\bsign[-_ ]?in\b|\blog[-_ ]?in\b", re.I)
# "from user_scanner.a.b import x, y" (x and y may be submodules), or "import user_scanner.a.b".
IMPORT_RE = re.compile(r"^[ \t]*(?:from[ \t]+(user_scanner(?:\.\w+)+)[ \t]+import[ \t]+(\([^)]*\)|[^\n#]*)"
                       r"|import[ \t]+(user_scanner(?:\.\w+)+))", re.M)
UNKNOWN_MODULE_RE = re.compile(r"(?:User|Email) module '([^']+)' not found")
URLISH_RE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:[/?#]\S*)?$", re.I)

NAME_KEYS = ("name", "full_name", "fullname", "display_name", "real_name")
LOCATION_KEYS = ("location", "city")
LINK_KEYS = ("website", "links", "social_links", "twitter", "github", "blog", "homepage",
             "webpages", "youtube", "twitch")
SOCIAL_KEYS = {"channel_url": "YouTube"}
BIO_KEYS = ("bio", "description", "about", "headline")

# One user-scanner process at a time across every scan in this SpiderFoot process.
_RUN_LOCK = threading.Lock()

# Username hits on sites that other modules also check follow the convention documented
# at the top of sfp_accounts.py, so that an account found by both is reported with the same
# data: user-scanner module -> spiderfoot/dicts/account-sites.json key, whose data
# SpiderFootHelpers.accountEventData() builds. The name is the username as looked up, not
# the URL user-scanner gives (a /users/{id} page, youtube.com without www., https://discord.com
# for a registration check), which is kept in the RAW_RIR_DATA of hits with profile data.
# twitchtracker answers only for Twitch channels, which is also how WhatsMyName checks Twitch.
ACCOUNT_MODULES = {
    "about_me": "about.me", "bluesky": "bluesky", "boardgamegeek": "boardgamegeek", "chess_com": "chess.com",
    "discord": "discord", "github": "github", "gitlab": "gitlab", "gravatar": "gravatar", "gtainside": "gtainside",
    "habbo_com": "habbo.com", "habbo_com_tr": "habbo.com.tr", "itch_io": "itch.io", "keybase": "keybase",
    "kik": "kik", "lichess": "lichess", "mastodon": "mastodon.social", "minecraft": "minecraft",
    "modrinth": "modrinth", "monkeytype": "monkeytype", "ok": "ok.ru", "osu": "osu", "pinterest": "pinterest",
    "roblox": "roblox", "snapchat": "snapchat", "speedrun": "speedrun", "telegram": "telegram",
    "tiktok": "tiktok", "truckersmp_user": "truckersmp", "twitchtracker": "twitch", "vk": "vk", "x": "x",
    "youtube": "youtube",
}


def _names(value) -> list:
    """Split a comma separated option (or a list option) into clean names."""
    if isinstance(value, (list, tuple)):
        items = value
    else:
        items = str(value or "").split(",")
    out = []
    for item in items:
        item = str(item).strip().lower()
        if item and item not in out:
            out.append(item)
    return out


class sfp_tool_userscanner(SpiderFootPlugin):

    meta = {
        'name': "Tool - user-scanner",
        'summary': "Check usernames (and, opt-in, email addresses) against a curated set of public profile pages and public APIs using the user-scanner tool.",
        'flags': ["tool", "slow"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Social Media"],
        'toolDetails': {
            'name': "user-scanner",
            'description': "MIT-licensed username/email OSINT CLI with 2700+ site checks (kaifcodec). "
            "Install it on its own, e.g. `pipx install user-scanner==1.5.2.6`, and point this module at the executable.",
            'website': "https://github.com/kaifcodec/user-scanner",
            'repository': "https://github.com/kaifcodec/user-scanner"
        },
    }

    opts = {
        'userscanner_path': "",
        'modules': ",".join(TIER_A),
        'extra_modules': "",
        'availability_checks': False,
        'email_checks': False,
        'email_modules': ",".join(EMAIL_ALLOW),
        'skip_reserved_domains': True,
        'verify_transport': True,
        'timeout': 15,
        'concurrency': 4,
        'batch_size': 25,
        'run_timeout': 300,
        'min_length': 4,
        'ignorenamedict': True,
        'ignoreworddict': True,
        'report_unlinked_hits': False,
        'username_details': False,
        'max_targets': 50,
        'use_proxy': True,
    }

    optdescs = {
        'userscanner_path': "Path to the user-scanner executable (installed with pipx or in its own virtualenv). Must be set.",
        'modules': "Comma-separated user-scanner username modules to run.",
        'extra_modules': "Extra username modules to add. Modules outside the vetted list only run after the installed module's source passes the transport/credential check (verify_transport).",
        'availability_checks': "Also run the registration-availability checks (discord, x, medal). They only say a name is taken and give no profile page.",
        'email_checks': "Opt-in: run quiet, read-only email-registration checks on e-mail addresses. Results are weak evidence (confidence 50).",
        'email_modules': "Email modules to use when email_checks is on. Only modules from the vetted read-only list are ever run.",
        'skip_reserved_domains': "Skip reserved test domains (example.com/.org/.net, *.example, *.test, *.invalid, *.localhost), which give false 'Registered' results.",
        'verify_transport': "Before the first run, read the installed tool's module files and drop any that impersonate a browser's TLS fingerprint, embed client credentials or (email) use a login/reset flow.",
        'timeout': "Per-request timeout in seconds passed to user-scanner (-t).",
        'concurrency': "Concurrent requests inside user-scanner (-C).",
        'batch_size': "Modules per user-scanner invocation, so a timeout loses one batch only.",
        'run_timeout': "Seconds to allow each user-scanner invocation.",
        'min_length': "Minimum username length to check.",
        'ignorenamedict': "Don't check usernames that are just stand-alone first names (too many false positives).",
        'ignoreworddict': "Don't check usernames that are dictionary words or common site paths (signup, oauth, ...), which many sites answer with a generic page.",
        'report_unlinked_hits': "Also report hits whose URL is only the site's home page (no profile page).",
        'username_details': "Also report the real name, location and linked sites of accounts found only because their name equals a USERNAME. "
        "Such matches are often other people who share the name, and other modules search and follow what is reported. "
        "Accounts linked from the target's pages always get these details.",
        'max_targets': "Maximum number of usernames and e-mail addresses to check per scan.",
        'use_proxy': "Route user-scanner through SpiderFoot's configured proxy (SOCKS5, TOR or HTTP). If the proxy type cannot be passed on, the module refuses to run.",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.checked = False
        self.package = None
        self.dropped = set()
        self.targets = 0
        self.fileFlags = dict()
        # Hits whose details were held back (username-only matches), by lower-cased username,
        # until the same name arrives read from a link to that profile.
        self.withheld = dict()
        self.__dataSource__ = "Social Media"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

        self.commonNames = SpiderFootHelpers.humanNamesFromWordlists()
        self.words = SpiderFootHelpers.dictionaryWordsFromWordlists()

    def watchedEvents(self):
        return ["USERNAME", "EMAILADDR"]

    def producedEvents(self):
        return ["ACCOUNT_EXTERNAL_OWNED", "SOCIAL_MEDIA", "RAW_RIR_DATA", "GEOINFO", "COUNTRY_NAME",
                "LINKED_URL_EXTERNAL", "EMAILADDR", "EMAILADDR_GENERIC", "DESCRIPTION_ABSTRACT"]

    # ---- input checks ----

    def acceptUsername(self, user: str) -> bool:
        if not (int(self.opts['min_length']) <= len(user) <= 64):
            self.debug(f"Skipping username of unsuitable length: {user}")
            return False
        if not SpiderFootHelpers.sanitiseInput(user, ['_']) or user[0] in '-.':
            self.debug(f"Skipping username with unsafe characters: {user}")
            return False
        low = user.lower()
        if low in str(self.opts.get('_genericusers', '')).split(","):
            self.debug(f"{user} is a generic account name, skipping.")
            return False
        if self.opts['ignorenamedict'] and low in self.commonNames:
            self.debug(f"{user} is found in our name dictionary, skipping.")
            return False
        if self.opts['ignoreworddict'] and (low in self.words or low in RESERVED_NAMES):
            self.debug(f"{user} is a dictionary word or a common site path, skipping.")
            return False
        return True

    def acceptEmail(self, email: str) -> bool:
        if not SpiderFootHelpers.validEmail(email) or email.startswith('-'):
            self.debug(f"Skipping invalid e-mail address: {email}")
            return False
        domain = email.rsplit('@', 1)[-1].lower()
        if self.opts['skip_reserved_domains'] and (domain in RESERVED_DOMAINS or domain.endswith(RESERVED_SUFFIXES)):
            self.debug(f"Skipping reserved domain address: {email}")
            return False
        return True

    # ---- tool checks ----

    def toolPath(self):
        exe = str(self.opts.get('userscanner_path') or '').strip()
        if not exe:
            self.error("You enabled sfp_tool_userscanner but did not set a path to the tool!")
            return None
        if not os.path.isfile(exe) or not os.access(exe, os.X_OK):
            self.error(f"user-scanner executable not found or not executable: {exe}")
            return None
        return exe

    def childEnv(self, home: str, config: str = None) -> dict:
        env = {
            'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
            'HOME': home,
            'LANG': 'C.UTF-8',
            'PYTHONIOENCODING': 'utf-8',
            'NO_COLOR': '1',
        }
        for key in ('SSL_CERT_FILE', 'SSL_CERT_DIR'):
            if os.environ.get(key):
                env[key] = os.environ[key]
        if config:
            env['USER_SCANNER_CONFIG'] = config
        return env

    def locatePackage(self, exe: str):
        """Find the installed user_scanner package directory without importing it."""
        candidates = []
        try:
            with open(exe, 'rb') as f:
                first = f.readline(1024).decode('utf-8', 'replace').strip()
        except OSError:
            first = ''
        if first.startswith('#!'):
            parts = first[2:].split()
            if parts and os.path.isabs(parts[0]) and os.path.basename(parts[0]) != 'env':
                with tempfile.TemporaryDirectory(prefix='sf-userscanner-') as tmp:
                    try:
                        p = subprocess.run([parts[0], '-I', '-c', PROBE], stdin=subprocess.DEVNULL,
                                           capture_output=True, encoding='utf-8', errors='replace',
                                           timeout=30, cwd=tmp, env=self.childEnv(tmp))
                        if p.returncode == 0 and p.stdout.strip():
                            candidates.append(p.stdout.strip().splitlines()[-1])
                    except (OSError, subprocess.SubprocessError) as e:
                        self.debug(f"Could not probe the user-scanner interpreter: {e}")
        bindir = Path(exe).resolve().parent
        candidates.extend(str(p) for p in sorted(bindir.parent.glob('lib/python3*/site-packages/user_scanner')))
        for c in candidates:
            if Path(c, 'user_scan').is_dir() and Path(c, 'email_scan').is_dir():
                return Path(c)
        return None

    def sourceFlags(self, path: Path, depth: int = 0, seen=None) -> set:
        """Reasons a module file (or a user_scanner module it imports) is unsafe to run."""
        seen = set() if seen is None else seen
        if path in seen:
            return set()
        seen.add(path)
        try:
            text = path.read_text(encoding='utf-8', errors='replace')
        except OSError:
            return {'unreadable'}
        flags = set()
        if BYPASS_RE.search(text):
            flags.add('browser impersonation')
        if depth == 0 and CREDENTIAL_RE.search(text):
            flags.add('embedded credential or password')
        if depth < 3:
            for m in IMPORT_RE.finditer(text):
                dotted = (m.group(1) or m.group(3)).split('.')[1:]
                targets = [dotted]
                # "from user_scanner.core import wrapper" imports the submodule core/wrapper.py
                for name in (m.group(2) or '').strip('()').split(','):
                    name = name.split()[0] if name.split() else ''
                    if name.isidentifier():
                        targets.append(dotted + [name])
                for parts in targets:
                    base = self.package.joinpath(*parts)
                    for dep in (base.with_suffix('.py'), base / '__init__.py'):
                        if dep.is_file():
                            flags |= self.sourceFlags(dep, depth + 1, seen)
        return flags

    def moduleFlags(self, kind: str, stem: str) -> set:
        key = (kind, stem)
        if key in self.fileFlags:
            return self.fileFlags[key]
        # The CLI looks modules up with dots read as underscores ("cv.ee" -> cv_ee.py).
        files = sorted(self.package.glob(f"{kind}/*/{stem.replace('.', '_')}.py"))
        flags = set() if files else {'not installed'}
        for f in files:
            if f.parent.name in BLOCKED_CATEGORIES[kind]:
                flags.add(f"{f.parent.name} category")
            flags |= self.sourceFlags(f)
            if kind == 'email_scan':
                text = f.read_text(encoding='utf-8', errors='replace')
                if NOTIFY_RE.search(text):
                    flags.add('login, sign-up or reset flow')
        self.fileFlags[key] = flags
        return flags

    def firstRun(self) -> bool:
        exe = self.toolPath()
        if not exe:
            self.errorState = True
            return False
        self.exe = exe
        if self.opts['use_proxy'] and self.proxyUrl() is False:
            self.errorState = True
            return False
        if self.opts['verify_transport']:
            self.package = self.locatePackage(exe)
            if self.package is None:
                self.info("Could not locate the installed user_scanner package to verify module transports; "
                          "running the vetted module list only.")
        return True

    def selectModules(self, email: bool) -> list:
        kind = 'email_scan' if email else 'user_scan'
        if email:
            vetted = set(EMAIL_ALLOW)
            wanted = _names(self.opts['email_modules'])
        else:
            vetted = set(TIER_A) | (set(TIER_B) if self.opts['availability_checks'] else set())
            wanted = _names(self.opts['modules']) + _names(self.opts['extra_modules'])
            if self.opts['availability_checks']:
                wanted += TIER_B

        chosen = []
        for stem in wanted:
            if stem in chosen or (kind, stem) in self.dropped:
                continue
            if not re.match(r'^[a-z0-9_.]{1,64}$', stem):
                self.info(f"Ignoring invalid user-scanner module name: {stem}")
                continue
            if email and stem not in vetted:
                self.info(f"Ignoring email module {stem}: only the vetted read-only email checks may run.")
                continue
            if not email and stem in USER_BLOCK:
                self.info(f"Ignoring blocked user-scanner module: {stem}")
                continue
            if not email and stem in TIER_B and not self.opts['availability_checks']:
                continue
            if self.package is None:
                if stem not in vetted:
                    self.info(f"Ignoring unvetted user-scanner module {stem}: its source could not be verified.")
                    continue
            else:
                flags = self.moduleFlags(kind, stem)
                if flags:
                    self.info(f"Dropping user-scanner module {stem}: {', '.join(sorted(flags))}.")
                    self.dropped.add((kind, stem))
                    continue
            chosen.append(stem)
        return chosen

    def proxyUrl(self):
        """The proxy line for user-scanner's -P file, None for no proxy, False if unusable."""
        ptype = str(self.opts.get('_socks1type') or '').upper()
        if not ptype:
            return None
        host = str(self.opts.get('_socks2addr') or '').strip()
        port = str(self.opts.get('_socks3port') or '').strip()
        scheme = {'5': 'socks5h', 'TOR': 'socks5h', 'HTTP': 'http'}.get(ptype)
        if not scheme or not host or not port.isdigit():
            self.error(f"SpiderFoot's proxy ({ptype}) cannot be passed to user-scanner (it supports HTTP and SOCKS5 only); "
                       "refusing to run without it. Disable use_proxy to run directly.")
            return False
        auth = ''
        user = str(self.opts.get('_socks4user') or '')
        if user:
            auth = f"{quote(user, safe='')}:{quote(str(self.opts.get('_socks5pwd') or ''), safe='')}@"
        return f"{scheme}://{auth}{host}:{port}"

    # ---- running ----

    def runBatch(self, target: str, email: bool, chunk: list):
        """Run user-scanner on one batch. Returns the parsed result list, or None."""
        kind = 'email_scan' if email else 'user_scan'
        with tempfile.TemporaryDirectory(prefix='sf-userscanner-') as tmp:
            cfg = os.path.join(tmp, 'us_config.json')
            with open(cfg, 'w', encoding='utf-8') as f:
                json.dump(CONFIG, f)
            out = os.path.join(tmp, 'out.json')
            argv = [self.exe, f"--email={target}" if email else f"--username={target}",
                    '-m', ','.join(chunk), '-f', 'json', '-o', out,
                    '-t', str(int(self.opts['timeout'])), '-C', str(int(self.opts['concurrency'])),
                    '-s', '1', '--no-nsfw']
            proxy = self.proxyUrl() if self.opts['use_proxy'] else None
            if proxy:
                pfile = os.path.join(tmp, 'proxies.txt')
                with open(pfile, 'w', encoding='utf-8') as f:
                    f.write(proxy + "\n")
                argv += ['-P', pfile]

            # The tool prints emoji and colour codes: decode as UTF-8 whatever
            # SpiderFoot's own locale is, so odd output can never raise here.
            with _RUN_LOCK:
                p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                                   encoding='utf-8', errors='replace',
                                   timeout=int(self.opts['run_timeout']), cwd=tmp,
                                   env=self.childEnv(tmp, cfg))

            if p.returncode == 1:
                m = UNKNOWN_MODULE_RE.search(p.stdout or '') or UNKNOWN_MODULE_RE.search(p.stderr or '')
                if m:
                    return ('unknown', m.group(1).strip().lower())
            if p.returncode != 0:
                lines = [ln for ln in ((p.stderr or '') + "\n" + (p.stdout or '')).splitlines() if ln.strip()]
                self.error(f"user-scanner failed on {target} (exit {p.returncode}): {lines[-1] if lines else 'no output'}")
                return None
            try:
                with open(out, encoding='utf-8') as f:
                    data = json.load(f)
            except FileNotFoundError:
                self.error(f"user-scanner wrote no results for {target}.")
                return None
            except (OSError, ValueError) as e:
                self.error(f"Couldn't parse the JSON output of user-scanner for {target}: {e}")
                return None
        if not isinstance(data, list) or not all(isinstance(r, dict) for r in data):
            self.error(f"Unexpected user-scanner output for {target}: not a list of results.")
            return None
        self.debug(f"user-scanner {kind} batch for {target}: {len(data)} results")
        return data

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        email = eventName == "EMAILADDR"
        if email and (not self.opts['email_checks'] or srcModuleName == self.__name__):
            return

        target = eventData.strip()
        key = f"{eventName}:{target.lower()}"
        if key in self.results:
            self.debug(f"Skipping {target} as already checked.")
            if not email:
                self.releaseWithheld(event, target)
            return
        self.results[key] = True

        if not (self.acceptEmail(target) if email else self.acceptUsername(target)):
            return

        if self.targets >= int(self.opts['max_targets']):
            self.debug(f"Reached max_targets, skipping {target}.")
            return

        if not self.checked:
            self.checked = True
            if not self.firstRun():
                return

        modules = self.selectModules(email)
        if not modules:
            self.debug("No user-scanner modules left to run.")
            return
        self.targets += 1

        size = max(1, int(self.opts['batch_size']))
        chunks = [modules[i:i + size] for i in range(0, len(modules), size)]
        for i, chunk in enumerate(chunks, start=1):
            if self.checkForStop():
                return
            data = None
            for _ in range(4):
                try:
                    data = self.runBatch(target, email, chunk)
                except subprocess.TimeoutExpired:
                    self.info(f"user-scanner timed out on {target} batch {i}.")
                    data = None
                    break
                except (FileNotFoundError, PermissionError) as e:
                    self.error(f"Unable to run user-scanner: {e}")
                    self.errorState = True
                    return
                except OSError as e:
                    self.error(f"Unable to run user-scanner: {e}")
                    data = None
                    break
                if isinstance(data, tuple):
                    bad = data[1]
                    self.info(f"user-scanner has no module named {bad}; dropping it for this scan.")
                    self.dropped.add(('email_scan' if email else 'user_scan', bad))
                    left = [m for m in chunk if m != bad and m.replace('.', '_') != bad.replace('.', '_')]
                    data = None
                    if not left or left == chunk:
                        # Nothing left, or the named module is not in this batch: don't rerun it unchanged.
                        break
                    chunk = left
                    continue
                break
            if data:
                self.processResults(event, target, email, data)

    # ---- mapping ----

    @staticmethod
    def stemOf(site: str) -> str:
        """user-scanner's site_name back to its module name ("Chess.com" -> chess_com)."""
        low = site.lower()
        return 'x' if low.startswith('x (') else low.replace('.', '_')

    def isProfileUrl(self, url: str, target: str) -> bool:
        try:
            p = urlparse(url)
        except ValueError:
            return False
        path = p.path.strip('/')
        if not path and not p.query and not p.fragment.strip('/'):
            return False
        hay = unquote(f"{p.path}?{p.query}#{p.fragment}").lower()
        return target.split('@')[0].lower() in hay or any(ch.isdigit() for ch in path)

    def processResults(self, event, target, email, data):
        field = 'email' if email else 'username'
        rows = [r for r in data if str(r.get(field) or '').lower() == target.lower()]
        errors = [r for r in rows if r.get('status') == 'Error']
        for r in errors:
            self.debug(f"user-scanner error on {r.get('site_name')}: {r.get('reason')}")
        if rows and len(errors) * 2 >= len(rows):
            self.info(f"user-scanner: {len(errors)} of {len(rows)} checks failed for {target}; "
                      "the sites may be blocking this network (consider a proxy).")

        # A USERNAME match may be someone else with the same name: their location, e-mail address
        # and links would be attributed to the target and searched or followed by other modules
        # (the rule sfp_gamingprofiles applies). sfp_social reports the name in a profile link of
        # the target's pages as a USERNAME whose parent is that link; the hit for that very profile
        # gets its details. An e-mail hit is about the target's own address.
        link = None if email else self.sourceLink(event)

        hit = 'Registered' if email else 'Found'
        for r in rows:
            if r.get('status') != hit:
                continue
            site = str(r.get('site_name') or '').strip()
            category = str(r.get('category') or '').strip() or 'Unknown'
            url = str(r.get('url') or '').strip()
            if not site or not url.startswith(('http://', 'https://')):
                self.debug(f"Skipping user-scanner hit without a usable URL: {site}")
                continue
            availability = not email and self.stemOf(site) in TIER_B and self.opts['availability_checks']
            if not email and not availability and not self.isProfileUrl(url, target) and not self.opts['report_unlinked_hits']:
                self.debug(f"Skipping {site}: user-scanner gave no profile page ({url}).")
                continue

            # A site other modules check too is reported as they report it (an email hit names no account).
            key = None if email else ACCOUNT_MODULES.get(self.stemOf(site))
            if key:
                data = SpiderFootHelpers.accountEventData(key, target)
                label = SpiderFootHelpers.accountSites()[key][0]
            else:
                data = f"{site} (Category: {category})\n<SFURL>{url}</SFURL>"
                label = site

            acc = SpiderFootEvent("ACCOUNT_EXTERNAL_OWNED", data, self.__name__, event)
            if email or availability:
                acc.confidence = 50
            self.notifyListeners(acc)

            extra = r.get('extra') if isinstance(r.get('extra'), dict) else {}
            media = r.get('media') if isinstance(r.get('media'), dict) else {}
            if extra or media or email:
                raw = json.dumps({'site': site, 'status': r.get('status'), 'url': url,
                                  'extra': extra, 'media': media}, sort_keys=True, ensure_ascii=False)
                if email:
                    raw = f"user-scanner reports {target} registered on {site} (unverified)\n{raw}"
                self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", raw, self.__name__, acc))
            details = email or self.opts['username_details'] or self.isLinkedProfile(url, link, target)
            self.mapExtra(acc, label, target, extra, details)
            if not details and extra:
                self.withheld.setdefault(target.lower(), []).append((acc, url, extra))

    def releaseWithheld(self, event, target):
        """A name checked before arrives again read from a profile link: that profile's hit gets its details now."""
        link = self.sourceLink(event)
        held = self.withheld.get(target.lower()) or []
        for item in list(held):
            acc, url, extra = item
            if self.isLinkedProfile(url, link, target):
                held.remove(item)
                self.mapDetails(acc, target, extra)

    @staticmethod
    def sourceLink(event):
        """The profile link a USERNAME was read from (its parent LINKED_URL_EXTERNAL or SOCIAL_MEDIA), or None."""
        parent = getattr(event, 'sourceEvent', None)
        if parent is None or parent.eventType not in ('LINKED_URL_EXTERNAL', 'SOCIAL_MEDIA'):
            return None
        m = re.search(r'<SFURL>(.*?)</SFURL>', parent.data or '')
        return m.group(1) if m else parent.data

    def isLinkedProfile(self, url: str, link: str, target: str) -> bool:
        """Whether a hit is the profile the USERNAME was read from: the link's site, with the name in the link."""
        if not link:
            return False

        def parts(u):
            try:
                p = urlparse(u)
                h = (p.hostname or '').lower()
            except ValueError:
                return '', ''
            return (h[4:] if h.startswith('www.') else h), unquote(f"{p.path}?{p.query}#{p.fragment}").lower()

        linkHost, linkPath = parts(link)
        return bool(linkHost) and parts(url)[0] == linkHost and target.lower() in linkPath

    def emit(self, eventType, data, parent):
        key = f"{eventType}:{data}"
        if key in self.results:
            return
        self.results[key] = True
        self.notifyListeners(SpiderFootEvent(eventType, data, self.__name__, parent))

    def mapExtra(self, acc, site, target, extra, details=True):
        """Report what a hit's profile says. Without details (a username-only match), only its
        description and the possible full name (as RAW_RIR_DATA) are reported."""
        def text(k):
            v = extra.get(k)
            return v.strip() if isinstance(v, str) else ''

        account = target.split('@')[0].lower()

        name = next((text(k) for k in NAME_KEYS if text(k)), '')
        if not name and (text('firstname') or text('lastname')):
            name = f"{text('firstname')} {text('lastname')}".strip()
        if name and name.lower() != account and name.lower() != target.lower():
            self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", f"Possible full name: {name}", self.__name__, acc))

        for k in BIO_KEYS:
            bio = text(k)
            if bio and not (self.links(bio) and ' ' not in bio):
                self.emit("DESCRIPTION_ABSTRACT", f"{site} profile {target}: {bio[:1000]}", acc)
                break

        if details:
            self.mapDetails(acc, target, extra)

    def mapDetails(self, acc, target, extra):
        """Report a hit's location, country, e-mail address and links."""
        def text(k):
            v = extra.get(k)
            return v.strip() if isinstance(v, str) else ''

        account = target.split('@')[0].lower()

        for k in LOCATION_KEYS:
            loc = text(k)
            if loc and len(loc) <= 100 and loc.lower() != account:
                self.emit("GEOINFO", loc, acc)
                # Free text: only a spelled-out country name counts. A trailing
                # two-letter part is usually a state ("San Francisco, CA").
                country = self.countryName(loc.split(',')[-1], codes=False)
                if country:
                    self.emit("COUNTRY_NAME", country, acc)

        country = text('country')
        if country:
            cname = self.countryName(country)
            if cname:
                self.emit("COUNTRY_NAME", cname, acc)
            elif len(country) > 2 and len(country) <= 100:
                self.emit("GEOINFO", country, acc)

        mail = text('email')
        if mail:
            generic = str(self.opts.get('_genericusers', '')).split(",")
            for addr in SpiderFootHelpers.extractEmailsFromText(mail):
                if not SpiderFootHelpers.validEmail(addr):
                    continue
                evtType = "EMAILADDR_GENERIC" if addr.split('@')[0].lower() in generic else "EMAILADDR"
                self.emit(evtType, addr, acc)

        for k in LINK_KEYS:
            for link in self.links(text(k)):
                self.emit("LINKED_URL_EXTERNAL", link, acc)

        for k, network in SOCIAL_KEYS.items():
            for link in self.links(text(k)):
                self.emit("SOCIAL_MEDIA", f"{network}: <SFURL>{link}</SFURL>", acc)

    @staticmethod
    def countryName(value: str, codes: bool = True):
        """Country name for a spelled-out name, or (codes=True) a two-letter country code."""
        value = (value or '').strip()
        if not value:
            return None
        if len(value) == 2:
            return SpiderFootHelpers.countryNameFromCountryCode(value) if codes else None
        # Also the other names of a country ("Türkiye", "Czechia", "The Netherlands")
        return SpiderFootHelpers.countryNameFromName(value)

    @staticmethod
    def links(value: str) -> list:
        out = []
        for token in re.split(r"[\s,]+", value or ''):
            token = token.strip().rstrip('.,;)').lstrip('(')
            if not token:
                continue
            if not token.lower().startswith(('http://', 'https://')):
                if not URLISH_RE.match(token):
                    continue
                token = 'https://' + token
            try:
                p = urlparse(token)
            except ValueError:
                continue
            if p.scheme in ('http', 'https') and '.' in p.netloc and token not in out:
                out.append(token)
        return out

# End of sfp_tool_userscanner class
