# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_accounts
# Purpose:      Identify the existence of a given acount on various sites thanks
#               to Micah Hoffman's (https://github.com/WebBreacher) list.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     18/02/2015
# Copyright:   (c) Steve Micallef 2015
# Licence:     MIT
# -------------------------------------------------------------------------------
"""Account Finder: check usernames on the WhatsMyName sites.

How accounts are reported (ACCOUNT_EXTERNAL_OWNED and SIMILAR_ACCOUNT_EXTERNAL)
------------------------------------------------------------------------------
Several modules check usernames on the same sites: this one, sfp_tool_userscanner,
sfp_gamingprofiles, sfp_youtube, sfp_telegram and sfp_discord. SpiderFoot merges
events whose type and data are identical (the unique views group results by type
and data, and correlation rules group and count by data), so when two modules
find the same account they must report it with byte-identical data, not two
spellings of it. The convention:

1. The data is ``"{label} (Category: {category})\\n<SFURL>{url}</SFURL>"``.

2. Every site that more than one module checks is listed once, in
   spiderfoot/dicts/account-sites.json, and its data is built only by
   ``SpiderFootHelpers.accountEventData(site_key, name)``. The file gives one
   label per site, without qualifiers such as "(User)" (WhatsMyName's
   "GitHub (User)" is reported as "GitHub"), a lower-case WhatsMyName category,
   and the site's own public profile URL, never an API endpoint, a search page
   or a third-party mirror. Only where the platform has no public profile page
   at all may a named, widely used third-party viewer stand in: Minecraft's
   URL is NameMC, as Mojang shows no profiles.

3. ``name`` (``{account}`` in the URL) is the name exactly as it was looked up
   (the data of the USERNAME event, after the site's strip_bad_char),
   percent-encoded with ``urllib.parse.quote(name, safe='')``. Not the platform's
   own spelling ("xPaw" for a lookup of "xpaw", "BotFather" for "botfather")
   and not a numeric id: only some of the modules ever learn those, so they
   would break the match.

4. A site with no public profile page (Discord) has no URL template, and the data
   is ``"{label} (Category: {category})\\nUsername {name} is registered ({label}
   has no public profile URL)"``, with the name lower-cased as Discord requires.

5. Any other site keeps the label, category and profile URL its own source gives
   (the WhatsMyName entry here, user-scanner's site_name in sfp_tool_userscanner).

Each module maps its own source's names to the site keys (WMN_ACCOUNT_SITES here,
ACCOUNT_MODULES in sfp_tool_userscanner, SITE in sfp_gamingprofiles). A site that
a second module starts to check is added to account-sites.json (with both modules
in its "modules" list), and the WhatsMyName names that check it to
WMN_ACCOUNT_SITES. This module's unit tests check that each module's output for
the same account is identical.
"""

import hashlib
import json
import random
import re
import threading
import time
import urllib.parse
from importlib import resources
from queue import Empty as QueueEmpty
from queue import Queue

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin

# WhatsMyName was archived in November 2026 with a final list of 691 sites
# (CC BY-SA 4.0). The archived file is still served; when it is not, the
# bundled list below is used on its own.
WMN_URL = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
WMN_CACHE_KEY = "sfaccounts_wmn_v3"
WMN_CACHE_HOURS = 168
STATE_CACHE_KEY = "sfaccounts_state_v4"
STATE_CACHE_HOURS = 72

# Supplementary sites in the WhatsMyName site format, shipped with SpiderFoot.
# An entry whose name matches a WhatsMyName site (ignoring case) replaces it,
# and {"name": ..., "valid": false} removes it.
EXTRA_PACKAGE = "spiderfoot.dicts"
EXTRA_FILE = "accounts-extra.json"

# Request headers a site entry may ask for. Entries that need anything else
# (cookies, anti-abuse tokens, authorization) are skipped rather than
# replayed: the list is third-party data and must never make SpiderFoot send
# a session or token it was handed.
SAFE_HEADERS = frozenset([
    'accept', 'accept-language', 'cache-control', 'content-type',
    'host', 'origin', 'referer', 'te', 'user-agent'
])

# A site entry may only swap SpiderFoot's user agent for another browser one.
# Entries that pose as a command-line client to get past a bot wall (such as
# GNOME GitLab's "curl/8.4.0" in front of Anubis) are skipped.
BROWSER_UA = re.compile(r'^Mozilla/5\.0 \(')

# Bundled entries may add "timeout" (seconds), SpiderFoot's one addition to
# the WhatsMyName site format, for sites that are slow to render a profile.
# It only ever raises the scan's _fetchtimeout.
MAX_SITE_TIMEOUT = 60

# Sites that are never checked, whatever the options. WhatsMyName lists
# Hudson Rock's infostealer-infection search, which answers from stolen
# credential logs: a breached-data lookup, not a public profile.
EXCLUDED_HOSTS = {
    'hudsonrock.com': "it looks names up in infostealer (breached) data",
}

# WhatsMyName 'protection' values that mean a check cannot work without
# solving a CAPTCHA or holding a logged-in session.
UNCHECKABLE_PROTECTION = frozenset(['captcha', 'user-auth'])

# Username-availability checks: WhatsMyName entries that ask a site's sign-up
# form whether a name is still free (or another internal "is this name taken"
# endpoint) instead of reading a public profile page or an official API. They
# only run with the availability_checks option, like sfp_discord's
# check_usernames and sfp_tool_userscanner's availability_checks: such
# endpoints are neither public profile pages nor documented APIs, and some are
# rate limited per IP address (Discord). Their answers say "taken" or
# "available" and never repeat the name, so musthavename does not apply to
# them. An entry is one when it is named here (every such entry of the final
# WhatsMyName list, checked against the list by test/live/test_live_sfp_accounts.py)
# or when its request or its answers look like one (AVAILABILITY_REQUEST,
# AVAILABILITY_ANSWER), so a renamed or new entry is caught too.
AVAILABILITY_SITES = frozenset([
    'anime-planet',             # /api/validation/username
    'boardgamegeek',            # api.geekdo.com/api/accounts/validate/username
    'buy me a coffee',          # /api/v1/check_availability
    'colourlovers',             # /ajax/check-username-availability
    'discord (user)',           # /api/v9/unique-username/username-attempt-unauthed (sign-up form)
    'electrobel',               # register.ajax, action=checkUsername
    'eporner',                  # /xhr/check/, act=check_login
    'fiverr',                   # /validate_username
    'folkd',                    # do=usernameExists (the registration form's check)
    'holopin',                  # /api/auth/username, {"available": ...}
    'instructables',            # /json-api/showAuthorExists (used by /account/register/)
    'kashipara',                # /ajax/checkNewUser.php
    'learn cw online',          # /api/user_exists.php (lcwo.net/signup's checkUsername())
    'levelblue',                # otx.alienvault.com/otxapi/auth/validate
    'minds',                    # /api/v3/register/validate
    'mod db',                   # autocomplete.php?a=username, {"available": ...}
    'pikabu',                   # ajax.php, route=signup/check-username
    'promodj',                  # /ajax/register.html
    'quizlet',                  # /webapi/3.2/users/check-username
    'roblox',                   # auth.roblox.com/v1/usernames/validate
    'scratch',                  # api.scratch.mit.edu/accounts/checkusername
    'steemit',                  # signup.steemit.com/api/check_username
    'stripchat',                # /api/front/users/checkUsername
    'tindie',                   # /accounts/check_username/
    'tryhackme',                # /api/user/exist/
    'wikimapia',                # /user/register/?check=username
    'wishlistr',                # /sign-up/?rs=checkUserName
    'wordpress.org (forums)',   # login.wordpress.org/wp-json/wporg/v1/username-available
    'wordpress.org (profiles)',  # the same endpoint
    'x',                        # api.x.com/i/users/username_available.json
    'znanija',                  # GraphQL operation NickAvailability
])

# The path, query or POST body of a sign-up or availability check. The host
# is left out ("theregister.com" is a news site), and so is a bare
# "available" (archive.org's Wayback Machine Availability API, /wayback/available,
# is an official API that looks up archived pages, not names): "available",
# "taken" and "free" only count after a name ("username/available",
# "{account}/taken", "isUsernameAvailable") and not inside a longer word
# ("available-games"). "{account}" is the name placeholder of the entry. A
# path segment that is just "check" ("join/check", "users/check?username=")
# counts too.
AVAILABILITY_REQUEST = re.compile(r"""
    sign[-_]?up | regist(?:er|ration) | validat(?:e|ion) | unique[-_]?username | availability
  | (?:user(?:name)?s?|nick(?:name)?s?|name|handle|login|check|is|\{account\})[-_/]?(?:is[-_]?)?(?:available|taken|free)(?![-\w])
  | (?:user(?:name)?s?|nick(?:name)?s?|name|handle)[-_]?check\b
  | is[-_]?(?:user(?:name)?|nick(?:name)?|name|handle)[-_]?(?:taken|free|available|valid|exists?)
  | check[-_]?(?:user[-_]?)?(?:name|nick|login|handle) | check[-_]?new[-_]?user
  | (?:user(?:name)?|author|screen[-_]?name|nick(?:name)?|login|handle|accounts?)[-_/]?exists?\b
  | /check(?=[/?\s]|$)
""", re.IGNORECASE | re.VERBOSE)

# e_string or m_string of such a check: a taken/available flag or the sign-up
# form's "already taken" message.
AVAILABILITY_ANSWER = re.compile(r"""
    "(?:is)?available"\s*: | "taken"\s*: | "isValid"\s*: | "user_exists"\s*: | "exists"\s*:
  | \b(?:already|is)\s+(?:taken|in\s+use|registered|exists?|unavailable)\b
  | \balready\s+exists?\b | \bis\s+(?:available|free)\b
  | \busername[_\s]+(?:is[_\s]+)?(?:taken|used|exists|valid)\b
  | \buser_taken\b | \bavalible\b | \bvalid\s+username\b
""", re.IGNORECASE | re.VERBOSE)

DNS_LABEL = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$')
_WORDLIST_LOCK = threading.Lock()

CHALLENGE_TITLE = re.compile(
    r'<title>\s*(?:Just a moment\.\.\.|Attention Required! \| Cloudflare|DDoS-Guard)',
    re.IGNORECASE
)

# WhatsMyName (and bundled) site names, lower-cased, that check one of the shared
# account sites (SpiderFootHelpers.accountSites(), spiderfoot/dicts/account-sites.json).
# Their own uri_pretty is often an API or a search page (Roblox's user search,
# TruckersMP's member search, the Discord registration endpoint) or a lesser
# third-party viewer (mcuuid.net for Minecraft, where account-sites.json names NameMC).
WMN_ACCOUNT_SITES = {
    'about.me': 'about.me',
    'bluesky username': 'bluesky',
    'boardgamegeek': 'boardgamegeek',
    'chess.com': 'chess.com',
    'discord (user)': 'discord',
    'github (user)': 'github',
    'gitlab': 'gitlab',
    'gravatar': 'gravatar',
    'gtainside.com': 'gtainside',
    'habbo.com': 'habbo.com',
    'habbo.com.tr': 'habbo.com.tr',
    'itch.io': 'itch.io',
    'keybase': 'keybase',
    'kick': 'kick',
    'kik': 'kik',
    'lichess.org': 'lichess',
    'mastodon-mastodon': 'mastodon.social',
    'mcuuid (minecraft)': 'minecraft',
    'modrinth': 'modrinth',
    'monkeytype': 'monkeytype',
    'ok.ru': 'ok.ru',
    'osu!': 'osu',
    'pinterest': 'pinterest',
    'roblox': 'roblox',
    'snapchat': 'snapchat',
    'speedrun': 'speedrun',
    'steam': 'steam',
    'telegram': 'telegram',
    'tiktok': 'tiktok',
    'truckersmp': 'truckersmp',
    'twitch': 'twitch',
    'vk': 'vk',
    'x': 'x',
    'youtube channel': 'youtube-c',
    'youtube user': 'youtube-user',
    'youtube user2': 'youtube',
}


class sfp_accounts(SpiderFootPlugin):

    meta = {
        'name': "Account Finder",
        'summary': "Look for possible associated accounts on about 700 social and other websites such as GitHub, osu!, Modrinth and Turkish forums.",
        'useCases': ["Footprint", "Passive"],
        'categories': ["Social Media"],
        'dataSource': {
            'website': "https://github.com/WebBreacher/WhatsMyName",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://github.com/WebBreacher/WhatsMyName",
                "https://github.com/WebBreacher/WhatsMyName/blob/main/wmn-data-schema.json"
            ],
            'description': "WhatsMyName lists how to tell from a site's public profile page or API "
            "whether a username exists there. The project was archived in November 2026 with a final "
            "list of 691 sites (CC BY-SA 4.0). SpiderFoot adds a bundled list of further sites in the "
            "same format, such as account markets, game modding communities and Turkish communities.",
        }
    }

    # Default options
    opts = {
        "ignorenamedict": True,
        "ignoreworddict": True,
        "musthavename": True,
        "userfromemail": True,
        "permutate": False,
        "usernamesize": 4,
        "extrasites": True,
        "categories": "",
        "skipcategories": "",
        "skipprotected": True,
        "availability_checks": False,
        "_maxthreads": 20
    }

    # Option descriptions
    optdescs = {
        "ignorenamedict": "Don't bother looking up names that are just stand-alone first names (too many false positives).",
        "ignoreworddict": "Don't bother looking up names that appear in the dictionary.",
        "musthavename": "The username must be mentioned on the social media page to consider it valid (helps avoid false positives). Not applied to the username-availability checks (see availability_checks) or to yes/no APIs such as lichess's, whose answers never repeat the name.",
        "userfromemail": "Extract usernames from e-mail addresses at all? If disabled this can reduce false positives for common usernames but for highly unique usernames it would result in missed accounts.",
        "permutate": "Look for the existence of account name permutations. Useful to identify fraudulent social media accounts or account squatting.",
        "usernamesize": "The minimum length of a username to query across social media sites. Helps avoid false positives for very common short usernames.",
        "extrasites": "Also check the sites in SpiderFoot's bundled list (account markets, game modding and Turkish communities). It is used on its own when the WhatsMyName list cannot be fetched. The list's removals of broken WhatsMyName sites apply either way.",
        "categories": "Only check sites in these WhatsMyName categories, comma-separated (for example: gaming,social,shopping). Leave empty to check all.",
        "skipcategories": "Skip sites in these WhatsMyName categories, comma-separated (for example: nsfw,dating).",
        "skipprotected": "Skip sites that WhatsMyName marks as needing a CAPTCHA or a logged-in session to check.",
        "availability_checks": "Also run the WhatsMyName checks that ask a site's sign-up form whether a name is still free "
        "(Discord, X, Roblox, Steemit, BoardGameGeek and about 25 others). Opt-in: they use internal registration endpoints "
        "rather than public profile pages, some are rate limited per IP address, and they only say a name is taken.",
        "_maxthreads": "Maximum threads"
    }

    results = None
    reportedUsers = list()
    siteResults = dict()
    sites = None
    blockedSites = None
    newlyBlocked = None
    errorState = False
    distrustedChecked = False
    lock = None
    _wordlists = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.commonNames = list()
        self.reportedUsers = list()
        self.siteResults = dict()
        self.sites = None
        self.blockedSites = set()
        self.newlyBlocked = dict()
        self.errorState = False
        self.distrustedChecked = False
        self.__dataSource__ = "Social Media"
        self.lock = threading.Lock()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

        self.commonNames, self.words = self.wordlists()

    @classmethod
    def wordlists(cls) -> tuple:
        """The first-name and dictionary word lists, read once per process (the dictionaries take a while)."""
        with _WORDLIST_LOCK:
            if cls._wordlists is None:
                cls._wordlists = (
                    frozenset(SpiderFootHelpers.humanNamesFromWordlists()),
                    frozenset(SpiderFootHelpers.dictionaryWordsFromWordlists())
                )
            return cls._wordlists

    def watchedEvents(self):
        return ["EMAILADDR", "DOMAIN_NAME", "HUMAN_NAME", "USERNAME"]

    def producedEvents(self):
        return ["USERNAME", "ACCOUNT_EXTERNAL_OWNED",
                "SIMILAR_ACCOUNT_EXTERNAL"]

    # ------------------------------------------------------------------
    # Site list
    # ------------------------------------------------------------------

    @staticmethod
    def siteProblem(site) -> str:
        """Return why a site entry cannot be used, or None when it is usable."""
        if not isinstance(site, dict):
            return "entry is not an object"

        for key in ('name', 'uri_check', 'e_string', 'm_string', 'cat'):
            if not isinstance(site.get(key), str):
                return f"'{key}' is missing or not a string"

        if not site['name'].strip():
            return "'name' is empty"

        for key in ('e_code', 'm_code'):
            code = site.get(key)
            if not isinstance(code, int) or isinstance(code, bool) or not 100 <= code <= 599:
                return f"'{key}' is missing or not an HTTP status code"

        if not site['uri_check'].startswith(('http://', 'https://')):
            return "'uri_check' is not an http(s) URL"

        if 'post_body' in site:
            if not isinstance(site['post_body'], str) or '{account}' not in site['post_body']:
                return "'post_body' has no {account} placeholder"
        elif '{account}' not in site['uri_check']:
            return "'uri_check' has no {account} placeholder"

        if 'uri_pretty' in site and not isinstance(site['uri_pretty'], str):
            return "'uri_pretty' is not a string"

        headers = site.get('headers')
        if headers is not None:
            if not isinstance(headers, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in headers.items()):
                return "'headers' is not a map of strings"

        if 'strip_bad_char' in site and not isinstance(site['strip_bad_char'], str):
            return "'strip_bad_char' is not a string"

        for key in ('known', 'protection'):
            if key in site and not (isinstance(site[key], list) and all(isinstance(v, str) for v in site[key])):
                return f"'{key}' is not a list of strings"

        if 'timeout' in site:
            t = site['timeout']
            if not isinstance(t, int) or isinstance(t, bool) or not 1 <= t <= MAX_SITE_TIMEOUT:
                return f"'timeout' is not a number of seconds between 1 and {MAX_SITE_TIMEOUT}"

        return None

    @staticmethod
    def isAvailabilityCheck(site: dict) -> bool:
        """Whether a site entry asks a sign-up form (or another "is this name free" endpoint) rather than reading a profile."""
        if site.get('name', '').strip().lower() in AVAILABILITY_SITES:
            return True

        url = urllib.parse.urlsplit(site.get('uri_check') or '')
        request = f"{url.path}?{url.query} {site.get('post_body') or ''}"
        if AVAILABILITY_REQUEST.search(request):
            return True

        return any(AVAILABILITY_ANSWER.search(site.get(key) or '') for key in ('e_string', 'm_string'))

    @staticmethod
    def siteTimeout(site: dict, default) -> int:
        """The fetch timeout for one site: the scan's _fetchtimeout, raised to the entry's own 'timeout' if it has one."""
        try:
            default = int(default)
        except (TypeError, ValueError):
            default = 30
        return max(default, site.get('timeout') or 0)

    def parseSiteList(self, content, source: str) -> list:
        """Parse a WhatsMyName-format document and return its usable site entries."""
        try:
            data = json.loads(content)
        except (TypeError, ValueError) as e:
            self.debug(f"Could not parse the site list from {source}: {e}")
            return []

        sites = data.get('sites') if isinstance(data, dict) else None
        if not isinstance(sites, list):
            self.debug(f"The site list from {source} has no 'sites' array")
            return []

        usable = list()
        for site in sites:
            # {"name": ..., "valid": false} only removes the site of that name, so it needs nothing else.
            if isinstance(site, dict) and site.get('valid') is False \
                    and isinstance(site.get('name'), str) and site['name'].strip():
                usable.append(site)
                continue

            problem = self.siteProblem(site)
            if problem:
                name = site.get('name') if isinstance(site, dict) else None
                self.debug(f"Ignoring site {name!r} from {source}: {problem}")
                continue
            usable.append(site)

        return usable

    def remoteSites(self) -> list:
        """The WhatsMyName sites: from the cache, the archived repository, or a stale cached copy."""
        content = self.sf.cacheGet(WMN_CACHE_KEY, WMN_CACHE_HOURS)
        if content:
            sites = self.parseSiteList(content, "the cached WhatsMyName list")
            if sites:
                return sites

        res = self.sf.fetchUrl(
            WMN_URL,
            timeout=self.opts.get('_fetchtimeout', 30),
            useragent="SpiderFoot"
        )
        if res and res.get('code') == '200' and res.get('content'):
            sites = self.parseSiteList(res['content'], WMN_URL)
            if sites:
                self.sf.cachePut(WMN_CACHE_KEY, res['content'])
                return sites

        code = res.get('code') if res else None
        self.info(f"Unable to fetch the WhatsMyName list from {WMN_URL} (HTTP {code})")

        # The project is archived and the file may go away; any earlier copy will do.
        content = self.sf.cacheGet(WMN_CACHE_KEY, 0)
        if content:
            sites = self.parseSiteList(content, "the stale cached WhatsMyName list")
            if sites:
                self.info("Using an older cached copy of the WhatsMyName list")
                return sites

        return []

    def bundledSites(self) -> list:
        """The supplementary sites shipped with SpiderFoot."""
        try:
            content = resources.files(EXTRA_PACKAGE).joinpath(EXTRA_FILE).read_text(encoding='utf-8')
        except (OSError, ModuleNotFoundError) as e:
            self.error(f"Unable to read the bundled site list {EXTRA_FILE}: {e}")
            return []

        return self.parseSiteList(content, EXTRA_FILE)

    @staticmethod
    def mergeSites(remote: list, extra: list) -> list:
        """Add the bundled entries to the remote ones; a bundled entry replaces a remote entry of the same name."""
        merged = dict()
        for site in remote:
            merged.setdefault(site['name'].lower(), site)
        for site in extra:
            key = site['name'].lower()
            merged.pop(key, None)
            merged[key] = site
        return list(merged.values())

    @staticmethod
    def categorySet(value) -> set:
        if isinstance(value, (list, tuple, set)):
            items = value
        else:
            items = str(value or '').split(',')
        cats = set()
        for item in items:
            item = str(item).strip().lower()
            if not item:
                continue
            cats.add('xx nsfw xx' if item == 'nsfw' else item)
        return cats

    def filterSites(self, sites: list) -> list:
        include = self.categorySet(self.opts.get('categories'))
        exclude = self.categorySet(self.opts.get('skipcategories'))
        availability = self.opts.get('availability_checks', False)

        usable = list()
        skipped = list()
        for site in sites:
            if site.get('valid', True) is False:
                continue

            host = urllib.parse.urlsplit(site['uri_check']).hostname or ''
            excluded = [why for h, why in EXCLUDED_HOSTS.items() if host == h or host.endswith('.' + h)]
            if excluded:
                self.debug(f"Skipping {site['name']}: {excluded[0]}")
                continue

            cat = site['cat'].lower()
            if include and cat not in include:
                continue
            if cat in exclude:
                continue

            protection = {p.lower() for p in site.get('protection') or []}
            if self.opts.get('skipprotected', True) and protection & UNCHECKABLE_PROTECTION:
                self.debug(f"Skipping {site['name']}: it needs {', '.join(sorted(protection & UNCHECKABLE_PROTECTION))} to check")
                continue

            headers = site.get('headers') or {}
            unsafe = [h for h in headers if h.lower() not in SAFE_HEADERS]
            if unsafe:
                self.debug(f"Skipping {site['name']}: it needs request headers SpiderFoot does not replay ({', '.join(unsafe)})")
                continue

            agents = [v for k, v in headers.items() if k.lower() == 'user-agent']
            if agents and not all(BROWSER_UA.match(v) for v in agents):
                self.debug(f"Skipping {site['name']}: it needs a non-browser user agent ({agents[0]})")
                continue

            if not availability and self.isAvailabilityCheck(site):
                skipped.append(site['name'])
                continue

            usable.append(site)

        if skipped:
            self.debug(f"Skipping {len(skipped)} username-availability check(s) (availability_checks is off): {', '.join(sorted(skipped))}")

        return usable

    def loadSites(self) -> list:
        remote = self.remoteSites()
        extra = self.bundledSites()
        # extrasites adds the bundled sites; the bundled list's removals of broken
        # WhatsMyName entries ({"name": ..., "valid": false}) always apply.
        if not self.opts.get('extrasites', True):
            extra = [s for s in extra if s.get('valid', True) is False]

        active = sum(1 for s in extra if s.get('valid', True) is not False)
        if not remote and active:
            self.info(f"Checking only the {active} sites of the bundled list")

        return self.filterSites(self.mergeSites(remote, extra))

    # ------------------------------------------------------------------
    # Checking one site
    # ------------------------------------------------------------------

    @staticmethod
    def buildRequest(site: dict, name: str) -> dict:
        """Fill a site entry in for one username.

        Returns a dict with url, post, headers, account (the name as sent) and
        label (the event data reported when the account exists), or None when
        the name cannot be checked on this site.
        """
        account = name
        for ch in site.get('strip_bad_char') or '':
            account = account.replace(ch, '')
        if not account:
            return None

        # Names that go into a host name must be valid DNS labels.
        if '{account}' in urllib.parse.urlsplit(site['uri_check']).netloc and not DNS_LABEL.match(account):
            return None

        quoted = urllib.parse.quote(account, safe='')
        url = site['uri_check'].replace('{account}', quoted)
        pretty = (site.get('uri_pretty') or site['uri_check']).replace('{account}', quoted)

        headers = dict(site['headers']) if site.get('headers') else None

        post = None
        if site.get('post_body'):
            ctype = ''
            for k, v in (headers or {}).items():
                if k.lower() == 'content-type':
                    ctype = v.lower()
            if 'json' in ctype:
                value = json.dumps(account)[1:-1]
            elif 'x-www-form-urlencoded' in ctype:
                value = urllib.parse.quote_plus(account)
            else:
                value = account
            post = site['post_body'].replace('{account}', value)

        # Sites other modules check too are reported the same way they report them.
        key = WMN_ACCOUNT_SITES.get(site['name'].strip().lower())
        if key:
            label = SpiderFootHelpers.accountEventData(key, account)
        else:
            label = f"{site['name']} (Category: {site['cat']})\n<SFURL>{pretty}</SFURL>"

        return {
            'url': url,
            'post': post,
            'headers': headers,
            'account': account,
            'label': label,
        }

    @staticmethod
    def wasRedirected(url: str, realurl: str) -> bool:
        """Whether fetchUrl followed a redirect to a different page (scheme, www. and trailing slashes aside)."""
        if not realurl:
            return False

        def norm(u):
            p = urllib.parse.urlsplit(u)
            host = p.netloc.lower()
            if host.startswith('www.'):
                host = host[4:]
            return (host, urllib.parse.unquote(p.path).rstrip('/'), p.query)

        return norm(url) != norm(realurl)

    @staticmethod
    def blockReason(site: dict, res: dict, content: str) -> str:
        """Why a response is an anti-bot wall or a rate limit rather than an answer, or None."""
        code = res.get('code')
        headers = res.get('headers') or {}

        if str(headers.get('cf-mitigated', '')).lower() == 'challenge':
            return "Cloudflare challenge"

        if code == '429' and 429 not in (site['e_code'], site['m_code']):
            return "rate limited (HTTP 429)"

        if code in ('403', '503') and content and CHALLENGE_TITLE.search(content):
            return f"bot challenge page (HTTP {code})"

        return None

    @staticmethod
    def pathAndQuery(url: str) -> str:
        """The unquoted path and query of a URL, the part a profile redirect can keep the name in."""
        p = urllib.parse.urlsplit(url or '')
        return urllib.parse.unquote(f"{p.path}?{p.query}")

    @staticmethod
    def isYesNoAnswer(site: dict, content: str) -> bool:
        """Whether the answer is a documented yes/no API's bare "true", such as lichess's exists=1."""
        return site.get('e_string') == 'true' and site.get('m_string') == 'false' and content.strip() == 'true'

    @staticmethod
    def siteDecision(site: dict, request: dict, res: dict, musthavename: bool = True) -> tuple:
        """Apply the WhatsMyName rules to one response.

        Returns (state, reason) where state is 'found', 'missing' or 'blocked'.

        An account exists when the status is e_code and e_string is in the
        body (e_code is "the HTTP response code for a good 'account is there'
        response" in the WhatsMyName schema, so an error page never counts).
        When e_code and m_code are the same the status cannot tell the two
        apart, so m_string in the body also means the account is missing.
        fetchUrl follows redirects, so an e_code or m_code in the 3xx range is
        matched by the redirect itself.
        """
        if not res:
            return 'missing', "no response"

        content = res.get('content')
        if isinstance(content, bytes):
            content = content.decode('utf-8', errors='replace')

        blocked = sfp_accounts.blockReason(site, res, content)
        if blocked:
            return 'blocked', blocked

        if not content:
            return 'missing', f"empty response (HTTP {res.get('code')})"

        code = res.get('code')
        e_code = site['e_code']
        m_code = site['m_code']
        redirected = sfp_accounts.wasRedirected(request['url'], res.get('realurl'))
        account = request['account']

        matched = code == str(e_code)
        if 300 <= e_code < 400 and redirected and str(code).startswith('2'):
            matched = True
        if not matched:
            return 'missing', f"HTTP {code}, expected {e_code}"

        if e_code != m_code:
            # Missing names redirect elsewhere; a profile may only be redirected to its canonical URL.
            # Only the path and query are compared, so a name that is part of the host name (z2u on
            # www.z2u.com) does not make a redirect to the home page look like the profile.
            if 300 <= m_code < 400 and not 300 <= e_code < 400 and redirected \
                    and account.lower() not in sfp_accounts.pathAndQuery(res.get('realurl')).lower():
                return 'missing', "redirected away from the profile"
        elif site['m_string'] and site['m_string'] in content:
            return 'missing', "m_string present"

        if site['e_string'] not in content:
            return 'missing', "e_string absent"

        # Availability checks answer "taken" or "available" and yes/no APIs a bare "true": neither repeats the name.
        if musthavename and not sfp_accounts.isAvailabilityCheck(site) and not sfp_accounts.isYesNoAnswer(site, content) \
                and account.lower() not in content.lower():
            return 'missing', "username not mentioned"

        # Some sites can't handle periods so treat bob.abc and bob as the same
        if "." in account:
            firstname = account.split(".")[0]
            if firstname + "<" in content or firstname + '"' in content:
                return 'missing', "site cut the username at the period"

        return 'found', "found"

    def checkSite(self, name, site):
        request = self.buildRequest(site, name)
        if request is None:
            return

        res = self.sf.fetchUrl(
            request['url'],
            postData=request['post'],
            headers=request['headers'],
            timeout=self.siteTimeout(site, self.opts.get('_fetchtimeout', 30)),
            useragent=self.opts.get('_useragent', 'SpiderFoot'),
            noLog=True,
            verify=False
        )

        state, reason = self.siteDecision(site, request, res, self.opts['musthavename'])

        if state == 'blocked':
            with self.lock:
                if site['name'] not in self.blockedSites:
                    self.blockedSites.add(site['name'])
                    self.newlyBlocked[site['name']] = reason
        elif reason == "username not mentioned":
            self.debug(f"Skipping {site['name']} as username not mentioned.")

        with self.lock:
            # The label is the event data; the site name is kept for distrustSites().
            self.siteResults[request['label']] = (site['name'], state == 'found')

    def checkSites(self, username, sites=None):
        def processSiteQueue(username, queue):
            try:
                while True:
                    # The queue is filled before the threads start, so empty means done.
                    site = queue.get_nowait()
                    try:
                        self.checkSite(username, site)
                    except Exception as e:
                        self.debug(f'Thread {threading.current_thread().name} exception: {e}')
            except QueueEmpty:
                return

        startTime = time.monotonic()

        # results will be collected in siteResults
        self.siteResults = {}
        self.newlyBlocked = {}

        sites = self.sites if sites is None else sites
        sites = [s for s in sites or [] if s['name'] not in self.blockedSites]
        if not sites:
            return []

        # load the queue
        queue = Queue()
        for site in sites:
            queue.put(site)

        # start the scan threads
        try:
            maxthreads = max(1, int(self.opts['_maxthreads']))
        except (TypeError, ValueError):
            maxthreads = 1
        threads = []
        for i in range(min(len(sites), maxthreads)):
            thread = threading.Thread(
                name=f'sfp_accounts_scan_{i}',
                target=processSiteQueue,
                args=(username, queue))
            thread.start()
            threads.append(thread)

        # wait for all scan threads to finish
        while threads:
            threads.pop(0).join()

        duration = max(time.monotonic() - startTime, 1e-6)
        scanRate = len(sites) / duration
        self.debug(f'Scan statistics: name={username}, count={len(self.siteResults)}, duration={duration:.2f}, rate={scanRate:.0f}')

        # One line for every site that refused this round, rather than one each
        # (the first round alone can hit a hundred bot walls from a datacenter).
        if self.newlyBlocked:
            listed = '; '.join(f"{name} ({why})" for name, why in sorted(self.newlyBlocked.items()))
            self.info(f"{len(self.newlyBlocked)} site(s) refused the check and will not be asked again in this scan: {listed}")

        return sorted(label for label, (name, found) in self.siteResults.items() if found)

    def generatePermutations(self, username):
        permutations = list()
        prefixsuffix = ['_', '-']
        replacements = {
            'a': ['4', 's'],
            'b': ['v', 'n'],
            'c': ['x', 'v'],
            'd': ['s', 'f'],
            'e': ['w', 'r'],
            'f': ['d', 'g'],
            'g': ['f', 'h'],
            'h': ['g', 'j', 'n'],
            'i': ['o', 'u', '1'],
            'j': ['k', 'h', 'i'],
            'k': ['l', 'j'],
            'l': ['i', '1', 'k'],
            'm': ['n'],
            'n': ['m'],
            'o': ['p', 'i', '0'],
            'p': ['o', 'q'],
            'r': ['t', 'e'],
            's': ['a', 'd', '5'],
            't': ['7', 'y', 'z', 'r'],
            'u': ['v', 'i', 'y', 'z'],
            'v': ['u', 'c', 'b'],
            'w': ['v', 'vv', 'q', 'e'],
            'x': ['z', 'y', 'c'],
            'y': ['z', 'x'],
            'z': ['y', 'x'],
            '0': ['o'],
            '1': ['l'],
            '2': ['5'],
            '3': ['e'],
            '4': ['a'],
            '5': ['s'],
            '6': ['b'],
            '7': ['t'],
            '8': ['b'],
            '9': []
        }
        pairs = {
            'oo': ['00'],
            'll': ['l1l', 'l1l', '111', '11'],
            '11': ['ll', 'lll', 'l1l', '1l1']
        }

        # Generate a set with replacements, then
        # add suffixes and prefixes.
        for pos, c in enumerate(username):
            for xc in replacements.get(c, []):
                permutations.append(username[0:pos] + xc + username[pos + 1:])

        # Search for common double-letter replacements
        for p in pairs:
            if p in username:
                for r in pairs[p]:
                    permutations.append(username.replace(p, r))

        # Search for prefixed and suffixed usernames
        for c in prefixsuffix:
            permutations.append(username + c)
            permutations.append(c + username)

        # Search for double character usernames
        for pos, c in enumerate(username):
            permutations.append(username[0:pos] + c + c + username[pos + 1:])

        return sorted(set(permutations) - {username})

    # ------------------------------------------------------------------
    # Event handling
    # ------------------------------------------------------------------

    def skipReason(self, user: str) -> str:
        """Why a name should not be looked up, or None."""
        name = user.lower()
        if name in self.opts.get('_genericusers', '').split(","):
            return "is a generic account name"
        if self.opts['ignorenamedict'] and name in self.commonNames:
            return "is found in our name dictionary"
        if self.opts['ignoreworddict'] and name in self.words:
            return "is found in our word dictionary"
        if len(user) < self.opts['usernamesize']:
            return "is too short"
        return None

    def isTargetName(self, name: str) -> bool:
        try:
            target = self.getTarget()
        except TypeError:
            return False
        return target.targetType == "USERNAME" and target.targetValue.lower() == name.lower()

    def distrustSites(self) -> None:
        """Drop sites that report a random garbage name as existing."""
        if self.distrustedChecked:
            return
        self.distrustedChecked = True

        # The verdict belongs to these exact site definitions: a changed e_string
        # or URL under the same name must be checked again.
        definitions = json.dumps(sorted(self.sites, key=lambda s: s['name']), sort_keys=True, ensure_ascii=True)
        cacheKey = f"{STATE_CACHE_KEY}_{hashlib.sha256(definitions.encode('utf-8')).hexdigest()[:16]}"

        # Check if a state cache exists first, to not have to do this all the time
        content = self.sf.cacheGet(cacheKey, STATE_CACHE_HOURS)
        if content:
            if content != "None":  # "None" is written to the cached file when no sites are distrusted
                delsites = [line for line in content.split("\n") if line]
                self.sites = [d for d in self.sites if d['name'] not in delsites]
            return

        randpool = 'abcdefghijklmnopqrstuvwxyz1234567890'
        randuser = ''.join([random.SystemRandom().choice(randpool) for x in range(10)])
        res = self.checkSites(randuser)
        if res:
            # A label does not always start with the site's name (see account-sites.json).
            delsites = sorted({self.siteResults[label][0] for label in res})
            for sitename in delsites:
                self.debug(f"Distrusting {sitename}")
            self.sites = [d for d in self.sites if d['name'] not in delsites]
        else:
            # The caching code needs *some* content
            delsites = "None"
        self.sf.cachePut(cacheKey, delsites)

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        users = set()

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Skip events coming from me unless they are USERNAME events
        if eventName != "USERNAME" and srcModuleName == "sfp_accounts":
            self.debug(f"Ignoring {eventName}, from self.")
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        # Only look up accounts when we've received a USERNAME event (possibly from
        # ourselves), since we want them to have gone through some verification by
        # this module, and we don't want duplicates (one based on EMAILADDR and another
        # based on USERNAME).
        if eventName == "USERNAME":
            reason = None if self.isTargetName(eventData) else self.skipReason(eventData)
            if reason:
                self.debug(f"{eventData} {reason}, skipping.")
                return
            self.lookupAccounts(eventData, event)
            return

        if eventName == "HUMAN_NAME":
            users.add(eventData.lower().replace(" ", ""))
            users.add(eventData.lower().replace(" ", "."))

        if eventName == "DOMAIN_NAME":
            kw = self.sf.domainKeyword(eventData, self.opts['_internettlds'])
            if not kw:
                return
            users.add(kw)

        if eventName == "EMAILADDR" and self.opts['userfromemail']:
            users.add(eventData.split("@")[0].lower())

        for user in sorted(users):
            if user == eventData or user in self.reportedUsers:
                continue

            reason = self.skipReason(user)
            if reason:
                self.debug(f"{user} {reason}, skipping.")
                continue

            evt = SpiderFootEvent("USERNAME", user, self.__name__, event)
            self.notifyListeners(evt)
            self.reportedUsers.append(user)

    def lookupAccounts(self, user, event):
        # The site list is loaded on the first lookup, not in setup(), so
        # enabling the module costs nothing until a username turns up.
        if self.sites is None:
            self.sites = self.loadSites()
            if not self.sites:
                self.error("No sites to check: the WhatsMyName list could not be fetched and the bundled list is disabled or empty")
                self.errorState = True
                return

        # Before the first lookup, see how trusted the sites are by
        # attempting to fetch a garbage user.
        self.distrustSites()

        for site in self.checkSites(user):
            evt = SpiderFootEvent("ACCOUNT_EXTERNAL_OWNED", site, self.__name__, event)
            self.notifyListeners(evt)

        if self.opts['permutate']:
            for puser in self.generatePermutations(user):
                for site in self.checkSites(puser):
                    evt = SpiderFootEvent("SIMILAR_ACCOUNT_EXTERNAL", site, self.__name__, event)
                    self.notifyListeners(evt)

# End of sfp_accounts class
