# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_discord
# Purpose:      Resolve Discord invites found on target sites to server details
#               and check whether usernames are registered on Discord. With an
#               operator-supplied bot token, also resolve Discord user ids and
#               read the previews of discoverable servers via the official API.
#
# Created:     2026-11-29
# Licence:     MIT
# -------------------------------------------------------------------------------

import datetime
import html
import json
import re
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin

# Invite links: discord.gg/{code}, discord.com/invite/{code} and the old
# discordapp.com/invite/{code}. discordapp.gg is a parked third-party domain
# and must never match.
INVITE_RE = re.compile(
    r'(?<![A-Za-z0-9.-])(?:https?://)?(?:(?:www|ptb|canary)\.)?'
    r'(?:discord(?:app)?\.com/invite|discord\.gg(?:/invite)?)/([A-Za-z0-9-]{2,32})(?![A-Za-z0-9-])',
    re.I)

# Profile links discord.com/users/{snowflake}. The page is a login-only app,
# so only the id (and the creation date it encodes) is usable.
USER_RE = re.compile(
    r'(?<![A-Za-z0-9.-])(?:https?://)?(?:(?:www|ptb|canary)\.)?discord(?:app)?\.com/users/([0-9]{17,20})(?![0-9])',
    re.I)

# Server widget embeds: <iframe src="https://discord.com/widget?id={guild}&theme=dark">
WIDGET_RE = re.compile(
    r'(?<![A-Za-z0-9.-])(?:https?:)?//(?:(?:www|ptb|canary)\.)?discord(?:app)?\.com/widget\?'
    r'(?:[^"\'\s<>]*?&(?:amp;)?)?id=([0-9]{17,20})(?![0-9])',
    re.I)

# User mentions as Discord writes them in message text, <@id> and the older <@!id>,
# raw or HTML-escaped. Only resolved with a bot token. Ids are matched as [0-9], never \d,
# which would also take Arabic-Indic or full-width digits (and int() accepts those).
MENTION_RE = re.compile(r'(?:<|&lt;|&#0*60;)@!?([0-9]{17,20})(?:>|&gt;|&#0*62;)', re.I)

# href="..." values; links in them reach the module as LINKED_URL_EXTERNAL.
HREF_ATTR_RE = re.compile(r"""\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.I)

# Bot tokens are base64url parts joined by dots. Anything else (spaces, line breaks,
# quotes) is refused before it is put in a header, where requests would quote it back
# in an InvalidHeader error. Used with fullmatch: "$" would let a trailing newline through.
BOT_TOKEN_RE = re.compile(r'[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){1,4}')

# Image hashes in user and guild objects ("a_" marks an animated one).
IMAGE_HASH_RE = re.compile(r'^(?:a_)?[0-9a-f]{32}$')

# Routes called with the bot token, and the keyless ones. A rate limit or refusal on one
# group never disables the other; a Cloudflare challenge (which is for this IP address,
# whatever the route) stops both.
BOT_ROUTES = ('bot-users', 'bot-previews')
KEYLESS_ROUTES = ('invites', 'widget', 'usernames')


class SingleUseHeaders(dict):
    """Request headers that hand out their secret ones to a single request.

    sflib.fetchUrl follows an HTTP "Refresh" header by calling itself again with the same
    headers argument, to whatever URL the header names. requests drops Authorization on a
    redirect to another host, but that new request is not a redirect to requests, so a
    Refresh served after a cross-host redirect (or by discord.com itself) would carry the
    bot token to the other host. fetchUrl reads the headers with keys() once per request;
    every read after the first leaves the secret headers out. A new instance is made for
    each attempt.
    """

    SECRET = ('Authorization',)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.handedOut = False

    def keys(self):
        handedOut, self.handedOut = self.handedOut, True
        return [k for k in super().keys() if not (handedOut and k in self.SECRET)]


def from_discord(url):
    """True when url is on https://discord.com (default port): where every API reply must come from."""
    try:
        parsed = urllib.parse.urlparse(url or '')
        port = parsed.port
    except ValueError:
        return False
    return parsed.scheme == 'https' and (parsed.hostname or '').lower() == 'discord.com' and port in (None, 443)


# The public flags of the user object (developers/resources/user#user-object-user-flags).
PUBLIC_FLAGS = (
    (1 << 0, 'STAFF'), (1 << 1, 'PARTNER'), (1 << 2, 'HYPESQUAD'), (1 << 3, 'BUG_HUNTER_LEVEL_1'),
    (1 << 6, 'HYPESQUAD_ONLINE_HOUSE_1'), (1 << 7, 'HYPESQUAD_ONLINE_HOUSE_2'), (1 << 8, 'HYPESQUAD_ONLINE_HOUSE_3'),
    (1 << 9, 'PREMIUM_EARLY_SUPPORTER'), (1 << 10, 'TEAM_PSEUDO_USER'), (1 << 14, 'BUG_HUNTER_LEVEL_2'),
    (1 << 16, 'VERIFIED_BOT'), (1 << 17, 'VERIFIED_DEVELOPER'), (1 << 18, 'CERTIFIED_MODERATOR'),
    (1 << 19, 'BOT_HTTP_INTERACTIONS'),
)

CDN = "https://cdn.discordapp.com"

# Discord's own username rules (2-32 of a-z 0-9 _ ., no "..", no "discord").
DISCORD_USERNAME_RE = re.compile(r'(?!.*\.\.)[a-z0-9_.]{2,32}')

STOPLIST = {'admin', 'root', 'test', 'user', 'info', 'support', 'contact', 'webmaster', 'null', 'none'}

DISCORD_EPOCH_MS = 1420070400000
API = "https://discord.com/api"


def snowflake_time(snowflake):
    """Return the creation time a Discord snowflake id encodes, or None.

    Args:
        snowflake (str): Discord id

    Returns:
        datetime.datetime: creation time (UTC), only when between 2015 and now
    """
    try:
        ms = (int(snowflake) >> 22) + DISCORD_EPOCH_MS
        created = datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None

    if not datetime.datetime(2015, 1, 1, tzinfo=datetime.timezone.utc) <= created <= datetime.datetime.now(datetime.timezone.utc):
        return None

    return created


def snowflake_date(snowflake):
    created = snowflake_time(snowflake)
    if not created:
        return None
    return created.strftime('%Y-%m-%dT%H:%M:%SZ')


def scan(regex, text):
    """Yield regex matches that are not a path segment of some other host."""
    for m in regex.finditer(text):
        start = m.start()
        if start and text[start - 1] == '/' and text[max(0, start - 2):start] != '//':
            continue
        yield m


def public_user(data, userId):
    """The public profile fields of a user object from GET /users/{id}.

    Only what Discord shows on anyone's profile is kept. Fields the object can carry for
    other scopes or the requester's own account (email, verified, flags, premium_type,
    mfa_enabled, locale) and cosmetics (decorations, collectibles) are dropped.

    Args:
        data (dict): user object
        userId (str): the id that was requested

    Returns:
        dict: profile fields
    """
    profile = {}
    for key in ('username', 'global_name'):
        if isinstance(data.get(key), str) and data[key].strip():
            profile[key] = data[key].strip()

    # "0" marks a migrated, unique username; anything else is a legacy name#tag.
    discriminator = data.get('discriminator')
    if isinstance(discriminator, str) and discriminator not in ('', '0'):
        profile['discriminator'] = discriminator

    for key in ('bot', 'system'):
        if data.get(key) is True:
            profile[key] = True

    for key, path in (('avatar', 'avatars'), ('banner', 'banners')):
        value = data.get(key)
        if isinstance(value, str) and IMAGE_HASH_RE.match(value):
            profile[f"{key}_url"] = f"{CDN}/{path}/{userId}/{value}.png"

    accent = data.get('accent_color')
    if isinstance(accent, int) and not isinstance(accent, bool) and 0 <= accent <= 0xFFFFFF:
        profile['accent_color'] = f"#{accent:06x}"

    flags = data.get('public_flags')
    if isinstance(flags, int) and not isinstance(flags, bool) and flags >= 0:
        profile['public_flags'] = flags
        profile['badges'] = [name for bit, name in PUBLIC_FLAGS if flags & bit]

    guild = data.get('primary_guild')
    if isinstance(guild, dict) and guild.get('identity_enabled') is True and re.fullmatch(r'[0-9]{17,20}', str(guild.get('identity_guild_id'))):
        tag = guild.get('tag')
        profile['server_tag'] = {'guild_id': str(guild['identity_guild_id']), 'tag': tag.strip()[:32] if isinstance(tag, str) else None}

    return profile


def preview_fields(data, guildId):
    """The fields of a guild preview that are kept: no emoji or sticker lists."""
    preview = {}
    for key in ('name', 'description'):
        if isinstance(data.get(key), str) and data[key].strip():
            preview[key] = data[key].strip()
    for key in ('approximate_member_count', 'approximate_presence_count'):
        if isinstance(data.get(key), int) and not isinstance(data.get(key), bool):
            preview[key] = data[key]
    features = data.get('features')
    if isinstance(features, list):
        preview['features'] = [f for f in features if isinstance(f, str)]
    icon = data.get('icon')
    if isinstance(icon, str) and IMAGE_HASH_RE.match(icon):
        preview['icon_url'] = f"{CDN}/icons/{guildId}/{icon}.png"
    for key in ('emojis', 'stickers'):
        if isinstance(data.get(key), list):
            preview[f"{key[:-1]}_count"] = len(data[key])
    return preview


class sfp_discord(SpiderFootPlugin):

    meta = {
        'name': "Discord",
        'summary': "Resolve Discord invites found on target sites and, optionally, check Discord username registration "
        "and resolve Discord user ids with a bot token.",
        'flags': ["apikey-optional"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Social Media"],
        'dataSource': {
            'website': "https://discord.com/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://discord.com/developers/docs/resources/invite#get-invite",
                "https://discord.com/developers/docs/resources/guild#get-guild-widget",
                "https://discord.com/developers/docs/reference#snowflakes",
                "https://discord.com/developers/docs/reference#authentication",
                "https://discord.com/developers/docs/resources/user#get-user",
                "https://discord.com/developers/docs/resources/guild#get-guild-preview",
                "https://discord.com/developers/docs/topics/rate-limits",
            ],
            'apiKeyInstructions': [
                "Visit https://discord.com/developers/applications and sign in with your own Discord account",
                "Click 'New Application', name it and create it",
                "Open the 'Bot' page of the application and click 'Reset Token'; copy the token it shows",
                "The bot needs no permissions or intents and is never added to a server: it only reads public "
                "user objects (GET /users/{id}) and the previews of servers listed in Server Discovery",
                "Paste the token here (with or without the 'Bot ' prefix). It is sent only in the Authorization "
                "header to https://discord.com/api and is never logged",
            ],
            'favIcon': "https://cdn.prod.website-files.com/6257adef93867e50d84d30e2/6266bc493fb42d4e27bb8393_847541504914fd33810e70a0ea73177e.ico",
            'logo': "https://cdn.prod.website-files.com/6257adef93867e50d84d30e2/6266bc493fb42d4e27bb8393_847541504914fd33810e70a0ea73177e.ico",
            'description': "Discord is a voice, video and text chat platform organised into servers (guilds), "
            "widely used by gaming, cheat and developer communities. "
            "Public invite links resolve, without logging in, to the server's name, id, description, "
            "member and online counts and the account that created the invite. "
            "Servers can also publish a widget with an instant invite and an online count. "
            "With an optional bot token, user ids found in discord.com/users links, mentions and invites "
            "resolve through the official API to the public profile (username, display name, avatar, banner, "
            "accent colour and badges), and servers listed in Server Discovery to their preview.",
        }
    }

    opts = {
        'api_key': '',
        'resolve_invites': True,
        'fetch_widget': True,
        'check_usernames': False,
        'min_username_length': 4,
        'max_invites': 25,
        'max_username_checks': 10,
        'max_bot_lookups': 50,
    }

    optdescs = {
        'api_key': "Discord bot token (optional). With it, Discord user ids found on the target (discord.com/users links, "
        "<@id> mentions, invite creators) are resolved through the official API to their public profile, and the "
        "previews of discoverable servers are read. Sent only in the Authorization header; never logged.",
        'resolve_invites': "Resolve Discord invite codes to server details.",
        'fetch_widget': "Fetch the server's public widget for its instant invite and online count (never member names).",
        'check_usernames': "Check whether a USERNAME is registered on Discord. Opt-in: it uses the username check of Discord's "
        "sign-up form, an internal endpoint that notifies no one, gives no profile page and is rate limited per IP address.",
        'min_username_length': "Skip usernames shorter than this.",
        'max_invites': "Max invites to resolve per scan.",
        'max_username_checks': "Max usernames to check per scan (Discord rate limits the check per IP address).",
        'max_bot_lookups': "Max requests made with the bot token per scan (user lookups and server previews).",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.invites_resolved = 0
        self.usernames_checked = 0
        self.bot_lookups = 0
        # Routes Discord has rate limited (or challenged) for the rest of the scan.
        self.disabled = set()
        self.warned = set()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

        # The bot token, when one is set and has the form Discord issues. An operator
        # may paste it with the "Bot " prefix of the Authorization header.
        self.botToken = None
        self.botTokenMalformed = False
        token = str(self.opts.get('api_key') or '').strip()
        if token[:4].lower() == 'bot ':
            token = token[4:].strip()
        if token:
            if len(token) <= 200 and BOT_TOKEN_RE.fullmatch(token):
                self.botToken = token
            else:
                self.botTokenMalformed = True

    def watchedEvents(self):
        return ["SOCIAL_MEDIA", "LINKED_URL_EXTERNAL", "TARGET_WEB_CONTENT", "USERNAME"]

    def producedEvents(self):
        return ["SOCIAL_MEDIA", "ACCOUNT_EXTERNAL_OWNED", "DESCRIPTION_ABSTRACT", "RAW_RIR_DATA", "USERNAME"]

    def seen(self, key):
        """Record key for this scan; return True when it was already recorded."""
        if key in self.results:
            return True
        self.results[key] = True
        return False

    def isRecursive(self, event):
        """True when this event, or one of its 3 nearest parents, came from this module."""
        evt = event
        for _ in range(4):
            if evt is None:
                return False
            if evt.module == self.__name__:
                return True
            evt = evt.sourceEvent
        return False

    def warnOnce(self, key, msg):
        if key in self.warned:
            return
        self.warned.add(key)
        self.error(self.scrub(msg))

    def scrub(self, text):
        """Mask the bot token in text that is about to be logged."""
        if not self.botToken:
            return str(text)
        return str(text).replace(self.botToken, 'XXX')

    def botReady(self, route):
        """True when a request on this bot-token route may be made now."""
        if not self.botToken:
            if self.botTokenMalformed:
                self.warnOnce("bot-token-format", "The Discord bot token option is not in the form Discord issues "
                              "(base64url parts joined by dots); not using it in this scan.")
            return False

        if route in self.disabled:
            return False

        if self.bot_lookups >= int(self.opts['max_bot_lookups']):
            if "bot-cap" not in self.warned:
                self.warned.add("bot-cap")
                self.debug("max_bot_lookups reached; no more bot token lookups in this scan")
            return False

        return True

    def request(self, route, url, body=None, auth=False):
        """Call the Discord API.

        Args:
            route (str): rate limit bucket name ("invites", "widget", "usernames", or a bot route)
            url (str): URL
            body (dict): JSON body to POST
            auth (bool): send the bot token (Authorization: Bot <token>)

        Returns:
            tuple: (HTTP status code as int, decoded JSON), or None when the call failed
        """
        if route in self.disabled:
            return None

        if auth:
            self.bot_lookups += 1
        group = BOT_ROUTES if route in BOT_ROUTES else KEYLESS_ROUTES

        for attempt in range(2):
            # New headers for each attempt: each one hands the token to a single request.
            headers = SingleUseHeaders({'Accept': 'application/json'})
            kwargs = {'timeout': self.opts['_fetchtimeout'], 'useragent': self.opts['_useragent'], 'headers': headers}
            if body is not None:
                headers['Content-Type'] = 'application/json'
                kwargs['postData'] = json.dumps(body)
            if auth:
                # Only ever sent to https://discord.com/api. requests drops it on a redirect to another
                # host, port or scheme, and SingleUseHeaders keeps sflib from sending it again on a Refresh.
                headers['Authorization'] = f"Bot {self.botToken}"

            res = self.sf.fetchUrl(url, **kwargs)

            if not res or res['code'] is None:
                self.debug(f"No response from Discord for {url}")
                return None

            if not from_discord(res.get('realurl') or url):
                # A redirect (or Refresh) to another host, port or to plain HTTP. The token was not
                # sent there; whatever answered is not Discord's API.
                self.disabled.add(route)
                self.warnOnce(f"redirect-{route}", f"Discord sent a {route} request to another host or to plain HTTP; "
                              f"ignoring the reply and skipping further {route} lookups in this scan.")
                return None

            code = int(res['code'])

            if (res.get('headers') or {}).get('cf-mitigated'):
                # A Cloudflare challenge for this IP address. It is never solved or worked around, and
                # every Discord route would get the same one, so Discord is not asked again this scan.
                self.disabled.update(BOT_ROUTES + KEYLESS_ROUTES)
                self.warnOnce("challenge", f"Discord answered a {route} request with a Cloudflare challenge (HTTP {code}); "
                              "SpiderFoot does not solve challenges, so no more Discord lookups are made in this scan.")
                return None

            if code >= 500:
                self.debug(f"Discord returned HTTP {code} for {url}")
                return None

            try:
                data = json.loads(res['content'] or '')
            except (TypeError, ValueError):
                data = None

            if code == 429:
                retry = None
                if isinstance(data, dict):
                    retry = data.get('retry_after')
                if retry is None:
                    retry = (res.get('headers') or {}).get('retry-after')
                try:
                    retry = float(retry)
                except (TypeError, ValueError):
                    retry = None

                if attempt == 0 and retry is not None and 0 <= retry <= 5:
                    time.sleep(retry)
                    continue

                # A global limit applies to the bot (with the token) or to this IP address
                # (without it), so it stops only that group of routes.
                if isinstance(data, dict) and data.get('global'):
                    self.disabled.update(group)
                else:
                    self.disabled.add(route)
                self.warnOnce(f"429-{route}", f"Discord rate limited {route} requests (retry after {retry} seconds); "
                              f"skipping further {route} lookups in this scan.")
                return None

            if not isinstance(data, dict):
                # An HTML page (a block page, or a challenge without the cf-mitigated header) or a
                # cut-off reply instead of the API's JSON. Checked before 401/403, so that a
                # page like that is not reported as Discord refusing the token. Not retried.
                self.disabled.add(route)
                self.warnOnce(f"unexpected-{route}", f"Unexpected non-JSON reply (HTTP {code}) from Discord for {url}; "
                              f"skipping further {route} lookups in this scan.")
                return None

            if auth and code in (401, 403):
                # 401: the token is wrong or revoked. 403 on a user lookup: the token may not
                # read users. Both stop the bot-token path; a 403 on a server preview stops only
                # previews. Keyless lookups carry on. Discord counts these towards its
                # invalid-request ban, so they are not retried.
                stopped = set(BOT_ROUTES) if code == 401 or route == 'bot-users' else {route}
                self.disabled.update(stopped)
                detail = f", Discord error {data.get('code')}: {str(data.get('message'))[:100]}"
                self.warnOnce(f"bot-{code}-{route}", f"Discord refused the bot token on {route} (HTTP {code}{detail}); "
                              f"not using the bot token for {' and '.join(sorted(stopped))} in this scan. "
                              "Invite and widget lookups carry on.")
                return None

            return code, data

        return None

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        # Events this module emitted come back to it; they hold nothing new.
        if event.module == self.__name__:
            return

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventName == "USERNAME":
            self.checkUsername(eventData, event)
            return

        if eventName == "SOCIAL_MEDIA":
            try:
                network, url = eventData.split(": ", 1)
            except ValueError:
                return
            if network.strip().lower() != "discord":
                return
            self.handleUrl(url.replace("<SFURL>", "").replace("</SFURL>", "").strip(), event)
            return

        if eventName == "LINKED_URL_EXTERNAL":
            self.handleUrl(eventData.strip(), event)
            return

        if eventName == "TARGET_WEB_CONTENT":
            self.handleContent(eventData, event)
            return

    def handleUrl(self, url, event):
        """Handle one link to Discord (from a SOCIAL_MEDIA or LINKED_URL_EXTERNAL event)."""
        m = INVITE_RE.match(url)
        if m:
            self.resolveInvite(m.group(1), event, fromContent=False)
            return

        m = USER_RE.match(url)
        if m:
            self.reportUser(m.group(1), event, 'link')
            return

        m = WIDGET_RE.match(url if '://' in url else '//' + url)
        if m:
            self.resolveWidgetEmbed(m.group(1), event)

    def handleContent(self, content, event):
        """Find invites written in page text, profile links and widget embeds."""
        if not content:
            return

        # Links in href attributes arrive separately as LINKED_URL_EXTERNAL, and so does
        # an invite written as the text of such a link (<a href="https://discord.gg/x">discord.gg/x</a>).
        linked = set()
        for href in HREF_ATTR_RE.finditer(content):
            m = INVITE_RE.match(html.unescape(href.group(1) or href.group(2) or '').strip())
            if m:
                linked.add(m.group(1))
        text = HREF_ATTR_RE.sub('href=""', content)

        for m in scan(INVITE_RE, text):
            if m.group(1) not in linked:
                self.resolveInvite(m.group(1), event, fromContent=True)

        for m in scan(USER_RE, content):
            self.reportUser(m.group(1), event, 'link')

        # Mentions name the people a message talks about; they are only looked up with a bot token.
        if self.botToken:
            for m in MENTION_RE.finditer(content):
                self.reportUser(m.group(1), event, 'mention')

        for m in WIDGET_RE.finditer(content):
            self.resolveWidgetEmbed(m.group(1), event)

    def reportUser(self, userId, event, origin):
        """Report a Discord user id: the creation date it encodes and, with a bot token, its public profile.

        Args:
            userId (str): snowflake
            event (SpiderFootEvent): event the id was found in
            origin (str): 'link' (a discord.com/users/{id} link) or 'mention' (<@id> in page text)
        """
        created = snowflake_date(userId)
        if not created:
            self.debug(f"Skipping Discord user id {userId}: not a plausible snowflake")
            return

        recursive = self.isRecursive(event)
        raw = {'discord_user_id': userId, 'created': created, 'url': f"https://discord.com/users/{userId}"}

        if origin == 'mention':
            # Reported only when the profile could be read: a bare id of someone a page
            # talks about adds nothing.
            if recursive or f"user:{userId}" in self.results:
                return
            profile = self.fetchUser(userId)
            if profile is None:
                return
            self.results[f"user:{userId}"] = True
            raw.update({'profile': profile, 'mention': True})
            self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(raw), self.__name__, event))
            return

        if not self.seen(f"user:{userId}"):
            profile = None if recursive else self.fetchUser(userId)
            if profile is not None:
                raw['profile'] = profile
            self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(raw), self.__name__, event))

        # A profile link that carried only an id gives the account's name, as sfp_gamingprofiles
        # does for Steam and Roblox ids. Not for mentions (other people, above), bots, or legacy
        # name#tag accounts, whose names are not unique.
        if recursive:
            return
        profile = self.results.get(f"bot-user:{userId}")
        if not profile or not profile.get('username') or 'discriminator' in profile or profile.get('bot') or profile.get('system'):
            return
        if not self.seen(f"user-name:{userId}"):
            self.notifyListeners(SpiderFootEvent("USERNAME", profile['username'], self.__name__, event))

    def fetchUser(self, userId):
        """Fetch a user's public profile with the bot token.

        Args:
            userId (str): snowflake

        Returns:
            dict: profile fields (see public_user), or None
        """
        key = f"bot-user:{userId}"
        if key in self.results:
            return self.results[key]

        if not self.botReady('bot-users'):
            return None

        profile = None
        res = self.request('bot-users', f"{API}/v10/users/{userId}", auth=True)
        if res:
            code, data = res
            if code == 200 and str(data.get('id')) == userId:
                profile = public_user(data, userId)
            elif code == 200:
                self.debug(f"Discord returned another user for id {userId}; ignoring it")
            else:
                self.debug(f"No Discord user {userId}: HTTP {code} {data.get('code')} {data.get('message')}")

        self.results[key] = profile
        return profile

    def fetchPreview(self, guildId):
        """Fetch the preview of a server with the bot token (only discoverable servers have one).

        Args:
            guildId (str): snowflake

        Returns:
            dict: preview fields (see preview_fields), or None
        """
        key = f"bot-preview:{guildId}"
        if key in self.results:
            return self.results[key]

        if not self.botReady('bot-previews'):
            return None

        preview = None
        res = self.request('bot-previews', f"{API}/v10/guilds/{guildId}/preview", auth=True)
        if res:
            code, data = res
            if code == 200 and str(data.get('id')) == guildId:
                preview = preview_fields(data, guildId)
            else:
                # 404 Unknown Guild: not in Server Discovery, or gone
                self.debug(f"No Discord preview for guild {guildId}: HTTP {code} {data.get('code')} {data.get('message')}")

        self.results[key] = preview
        return preview

    def fetchWidget(self, guildId):
        """Return the public widget fields that are safe to keep, None when there is none."""
        if not self.opts['fetch_widget']:
            return None

        key = f"widget:{guildId}"
        if key in self.results:
            return self.results[key]

        widget = None
        res = self.request("widget", f"{API}/guilds/{guildId}/widget.json")
        if res:
            code, data = res
            if code == 200 and str(data.get('id')) == guildId:
                # members[] lists online members' display names: never kept.
                widget = {
                    'name': data.get('name'),
                    'instant_invite': data.get('instant_invite'),
                    'presence_count': data.get('presence_count'),
                }
            elif code == 403 and data.get('code') == 50004:
                widget = {'disabled': True}
            else:
                self.debug(f"No Discord widget for guild {guildId}: HTTP {code} {data.get('message')}")

        self.results[key] = widget
        return widget

    def resolveWidgetEmbed(self, guildId, event):
        """Report a server whose widget is embedded on the target site."""
        if self.isRecursive(event) or self.seen(f"guild-embed:{guildId}"):
            return

        widget = self.fetchWidget(guildId)
        live = bool(widget) and not widget.get('disabled')
        # With a bot token, a server in Server Discovery also has a preview, even when its widget is off.
        preview = self.fetchPreview(guildId) if snowflake_date(guildId) else None
        if not live and not preview:
            return

        raw = {
            'guild_id': guildId,
            'name': (widget or {}).get('name') or (preview or {}).get('name'),
            'created': snowflake_date(guildId),
        }
        if live:
            raw['widget'] = {'instant_invite': widget.get('instant_invite'), 'presence_count': widget.get('presence_count')}
        elif widget:
            raw['widget'] = widget
        if preview:
            raw['preview'] = preview

        parent = event
        invite = widget.get('instant_invite') if live else None
        if invite and INVITE_RE.match(invite):
            parent = SpiderFootEvent("SOCIAL_MEDIA", f"Discord: <SFURL>{invite}</SFURL>", self.__name__, event)
            self.notifyListeners(parent)

        description = (preview or {}).get('description')
        if description and not self.seen(f"guild-description:{guildId}"):
            text = re.sub(r'\s+', ' ', description)[:1000]
            self.notifyListeners(SpiderFootEvent("DESCRIPTION_ABSTRACT", f"Discord server {raw['name']} ({guildId}): {text}",
                                                 self.__name__, parent))

        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(raw), self.__name__, parent))

    def resolveInvite(self, code, event, fromContent):
        """Resolve an invite code to its server and report it.

        Args:
            code (str): invite code
            event (SpiderFootEvent): event the invite was found in
            fromContent (bool): found in page text (no SOCIAL_MEDIA event exists for it yet)
        """
        if not self.opts['resolve_invites']:
            return

        if self.isRecursive(event):
            self.debug(f"Not resolving Discord invite {code}: found in this module's own output")
            return

        # re.I lets [A-Za-z] match İ, ı, ſ and the Kelvin sign; Discord codes are ASCII.
        if not code.isascii():
            self.debug(f"Skipping Discord invite {code}: not an ASCII invite code")
            return

        # Codes are case-sensitive (r3sSKJJ), so they are not lowercased.
        if self.seen(f"invite:{code}"):
            return

        if self.invites_resolved >= int(self.opts['max_invites']):
            self.debug(f"Skipping Discord invite {code}: max_invites reached")
            return

        self.invites_resolved += 1
        res = self.request("invites", f"{API}/v10/invites/{code}?with_counts=true&with_expiration=true")
        if not res:
            return

        status, data = res
        if status == 404:
            self.debug(f"Discord invite {code} is unknown or expired ({data.get('message')})")
            return

        if status != 200:
            self.debug(f"Discord returned HTTP {status} for invite {code}: {data.get('message')}")
            return

        guild = data.get('guild')
        if not isinstance(guild, dict) or not guild.get('id'):
            # Group DM and friend invites carry no server.
            self.debug(f"Discord invite {code} is not a server invite")
            return

        guildId = str(guild['id'])
        name = guild.get('name') or ''
        profile = data.get('profile') if isinstance(data.get('profile'), dict) else {}

        raw = {
            'code': data.get('code') or code,
            'guild_id': guildId,
            'name': name,
            'vanity_url_code': guild.get('vanity_url_code'),
            'created': snowflake_date(guildId),
            'member_count': data.get('approximate_member_count', profile.get('member_count')),
            'presence_count': data.get('approximate_presence_count', profile.get('online_count')),
            'verification_level': guild.get('verification_level'),
            'nsfw': guild.get('nsfw'),
            'expires_at': data.get('expires_at'),
        }

        channel = data.get('channel')
        if isinstance(channel, dict) and channel.get('name'):
            raw['channel'] = channel.get('name')

        inviter = data.get('inviter')
        if isinstance(inviter, dict) and inviter.get('id'):
            # Whoever made the link, not necessarily the target: kept in the raw data only.
            inviterId = str(inviter.get('id'))
            raw['inviter'] = {
                'id': inviterId,
                'username': inviter.get('username'),
                'global_name': inviter.get('global_name'),
                'created': snowflake_date(inviter.get('id')),
            }
            inviterProfile = self.fetchUser(inviterId) if snowflake_date(inviterId) else None
            if inviterProfile is not None:
                raw['inviter']['profile'] = inviterProfile

        widget = self.fetchWidget(guildId)
        if widget is not None:
            raw['widget'] = widget if widget.get('disabled') else {
                'instant_invite': widget.get('instant_invite'),
                'presence_count': widget.get('presence_count'),
            }

        preview = self.fetchPreview(guildId) if snowflake_date(guildId) else None
        if preview:
            raw['preview'] = preview

        parent = event
        if fromContent:
            parent = SpiderFootEvent("SOCIAL_MEDIA", f"Discord: <SFURL>https://discord.gg/{code}</SFURL>",
                                     self.__name__, event)
            self.notifyListeners(parent)

        description = (guild.get('description') or profile.get('description') or (preview or {}).get('description') or '').strip()
        if description and not self.seen(f"guild-description:{guildId}"):
            text = re.sub(r'\s+', ' ', description)[:1000]
            self.notifyListeners(SpiderFootEvent("DESCRIPTION_ABSTRACT", f"Discord server {name} ({guildId}): {text}",
                                                 self.__name__, parent))

        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(raw), self.__name__, parent))

    def checkUsername(self, username, event):
        """Report a USERNAME that is registered on Discord."""
        if not self.opts['check_usernames']:
            return

        if not username or '@' in username or ' ' in username or username.isdigit():
            return

        # Discord names are ASCII. Lowercasing a non-ASCII name could make an ASCII one of it
        # (the Kelvin sign K becomes k), which would be someone else's Discord name.
        if not username.isascii():
            return

        name = username.lower()
        if name in STOPLIST or name in self.opts.get('_genericusers', '').split(','):
            return

        if len(name) < int(self.opts['min_username_length']):
            return

        if not DISCORD_USERNAME_RE.fullmatch(name) or 'discord' in name:
            self.debug(f"Skipping {username}: not a valid Discord username")
            return

        if self.isRecursive(event) or self.seen(f"username:{name}"):
            return

        if self.usernames_checked >= int(self.opts['max_username_checks']):
            self.debug(f"Skipping {username}: max_username_checks reached")
            return

        self.usernames_checked += 1
        res = self.request("usernames", f"{API}/v9/unique-username/username-attempt-unauthed", body={'username': name})
        if not res:
            return

        status, data = res
        if status == 400 and ('captcha_key' in data or 'captcha_sitekey' in data):
            # Bot protection: never solved or worked around, so no more checks this scan.
            self.disabled.add("usernames")
            self.warnOnce("captcha-usernames", "Discord asked for a CAPTCHA on the username check; "
                          "skipping further username checks in this scan.")
            return

        if status == 400:
            errors = data.get('errors')
            field = errors.get('username') if isinstance(errors, dict) else None
            detail = field.get('_errors') if isinstance(field, dict) else None
            reason = detail[0].get('code') if isinstance(detail, list) and detail and isinstance(detail[0], dict) else None
            self.debug(f"Discord cannot check {username}: {reason or data.get('message')}")
            return

        if status != 200 or not isinstance(data.get('taken'), bool):
            self.debug(f"Unexpected reply from Discord for username {username}: HTTP {status}")
            return

        if not data['taken']:
            self.debug(f"{username} is not registered on Discord")
            return

        # Discord has no public profile page; the shared account convention (top of sfp_accounts.py)
        # reports the lower-cased name, as sfp_accounts and sfp_tool_userscanner do.
        self.notifyListeners(SpiderFootEvent(
            "ACCOUNT_EXTERNAL_OWNED", SpiderFootHelpers.accountEventData('discord', name), self.__name__, event))

# End of sfp_discord class
