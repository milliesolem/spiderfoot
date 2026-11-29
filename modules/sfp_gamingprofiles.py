# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_gamingprofiles
# Purpose:      Find and enrich Steam, Roblox, Minecraft, Twitch and Kick accounts
#               for usernames and profile links.
#
# Created:     2026-11-29
# Licence:     MIT
# -------------------------------------------------------------------------------

import base64
import datetime
import html
import json
import re
import time
import urllib.parse
import xml.etree.ElementTree as ET

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin

STOPLIST = {'admin', 'root', 'test', 'user', 'info', 'support', 'contact', 'webmaster', 'null', 'none'}

# What each platform accepts as a name (checked before any request is sent).
NAME_RE = {
    'steam': re.compile(r'^[A-Za-z0-9_-]{2,32}$'),
    'roblox': re.compile(r'^(?=.{3,20}$)[A-Za-z0-9]+(?:_[A-Za-z0-9]+)?$'),
    'minecraft': re.compile(r'^[A-Za-z0-9_]{3,16}$'),
    'twitch': re.compile(r'^[A-Za-z0-9][A-Za-z0-9_]{3,24}$'),
    'kick': re.compile(r'^[A-Za-z0-9_]{3,25}$'),
}
STEAM_ID64_RE = re.compile(r'^7656119\d{10}$')
KICK_SLUG_RE = re.compile(r'^[A-Za-z0-9_-]{3,25}$')
UUID_RE = re.compile(r'^[0-9a-f]{32}$')

# Steam profile links written in page text (links in href attributes reach the
# module separately as LINKED_URL_EXTERNAL).
STEAM_TEXT_RE = re.compile(
    r'(?<![A-Za-z0-9.-])(?:https?://)?(?:www\.)?steamcommunity\.com/'
    r'(?:id/([A-Za-z0-9_-]{2,32})(?![A-Za-z0-9_-])|profiles/(7656119\d{10})(?!\d))',
    re.I)
# Link attributes, quoted or not (sfp_spider reports these as LINKED_URL_EXTERNAL).
LINK_ATTR_RE = re.compile(r'''\b(?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))''', re.I)

# First path segments that are site features rather than channels.
RESERVED = {
    # subs and popout pages name the channel in the next segment (twitch.tv/subs/{channel},
    # kick.com/popout/{channel}/chat). sfp_social keeps the same sets.
    'twitch': {'directory', 'downloads', 'drops', 'friends', 'inventory', 'jobs', 'login', 'messages', 'moderator',
               'p', 'payments', 'popout', 'prime', 'search', 'settings', 'signup', 'store', 'subs', 'subscriptions',
               'team', 'turbo', 'videos', 'wallet'},
    'kick': {'about', 'api', 'browse', 'categories', 'category', 'community-guidelines', 'dashboard', 'dmca-policy',
             'following', 'login', 'popout', 'privacy-policy', 'search', 'signup', 'terms-of-service', 'video'},
}

# SOCIAL_MEDIA networks this module enriches (sfp_social names them so).
NETWORKS = {'steam', 'twitch', 'kick', 'roblox', 'minecraft', 'namemc'}

# Networks sfp_social does not recognise: a verified link to them becomes SOCIAL_MEDIA here.
# sfp_social reports Roblox (users/{id}) and NameMC ("Minecraft") links as well as Steam,
# Twitch and Kick ones, so none are left; a platform added here later that sfp_social does
# not know belongs in this set.
UNCOVERED = set()

# ACCOUNT_EXTERNAL_OWNED for a USERNAME match follows the convention documented at the
# top of sfp_accounts.py: SITE's keys are spiderfoot/dicts/account-sites.json keys, the
# data comes from SpiderFootHelpers.accountEventData(), and the name is the USERNAME as
# looked up, so an account sfp_accounts or sfp_tool_userscanner also finds is reported
# with the same data.
SITE = {'steam': 'Steam', 'roblox': 'Roblox', 'minecraft': 'Minecraft', 'twitch': 'Twitch', 'kick': 'Kick'}

KICK_SOCIALS = {
    'instagram': lambda h: f"https://www.instagram.com/{h}",
    'twitter': lambda h: f"https://x.com/{h}",
    'youtube': lambda h: f"https://www.youtube.com/{h if h.startswith('@') else '@' + h}",
    'tiktok': lambda h: f"https://www.tiktok.com/@{h.lstrip('@')}",
    'facebook': lambda h: f"https://www.facebook.com/{h}",
    'discord': lambda h: f"https://discord.gg/{h}",
}


class Unexpected(ValueError):
    """The platform answered with something other than a profile or a not-found reply."""


def clean_text(text, limit=1000):
    """Strip tags, unescape entities and collapse whitespace."""
    if not text or not isinstance(text, str):
        return ''
    text = re.sub(r'<br\s*/?>', ' ', text, flags=re.I)
    text = re.sub(r'<[^>]+>', ' ', text)
    text = re.sub(r'\s+', ' ', html.unescape(text)).strip()
    return text[:limit]


def looks_like_name(text):
    """True for 2 to 4 capitalised alphabetic words, such as "Robin Walker" or "Ömer Şahin"."""
    words = (text or '').strip().split(' ')
    if not 2 <= len(words) <= 4:
        return False
    for word in words:
        if len(word) < 2 or not word[0].isupper():
            return False
        if not all(c.isalpha() or c in "'-" for c in word[1:]):
            return False
        if not any(c.islower() for c in word[1:]):
            return False
    return True


def parse_steam_xml(content):
    """Parse a steamcommunity.com ?xml=1 reply.

    Returns:
        dict: profile fields, or None when Steam says the profile does not exist

    Raises:
        Unexpected: not a Steam profile document
    """
    if not content or '<!ENTITY' in content:
        raise Unexpected("empty or not a Steam XML document")

    try:
        root = ET.fromstring(content)
    except ET.ParseError as e:
        raise Unexpected(f"XML parse error: {e}") from None

    if root.tag == 'response':
        error = (root.findtext('error') or '').strip()
        if 'could not be found' in error:
            return None
        raise Unexpected(f"Steam error: {error[:100]}")

    id64 = (root.findtext('steamID64') or '').strip()
    if root.tag != 'profile' or not STEAM_ID64_RE.match(id64):
        raise Unexpected(f"unexpected XML root <{root.tag}>")

    def text(tag):
        return (root.findtext(tag) or '').strip()

    groups = []
    for group in root.findall('groups/group'):
        name = (group.findtext('groupName') or '').strip()
        if name:
            groups.append(name)

    return {
        'steamid64': id64,
        'persona': text('steamID'),
        'custom_url': text('customURL'),
        'privacy': text('privacyState'),
        'member_since': text('memberSince'),
        'location': text('location'),
        'realname': text('realname'),
        'summary': root.findtext('summary') or '',
        'vac_banned': text('vacBanned') == '1',
        'trade_ban': text('tradeBanState'),
        'limited': text('isLimitedAccount') == '1',
        'groups': groups,
    }


def steam_summary_links(summary):
    """Links in a Steam summary, unwrapped from Steam's linkfilter redirector."""
    links = []
    for m in re.finditer(r'href="([^"]+)"', summary or ''):
        href = html.unescape(m.group(1))
        lf = re.search(r'linkfilter/\?(?:[^"&]*&)?u=([^"&]+)', href)
        if lf:
            href = urllib.parse.unquote(lf.group(1))
        if re.match(r'^https?://[^\s"<>]+$', href) and href not in links:
            links.append(href)
    return links


def parse_meta(page):
    """Map og:/twitter:/name meta tags to their content, whatever the attribute order or quotes."""
    meta = {}
    for tag in re.findall(r'<meta\b[^>]*>', page or '', re.I):
        attrs = {}
        for m in re.finditer(r'''([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')''', tag):
            attrs[m.group(1).lower()] = html.unescape(m.group(2) if m.group(2) is not None else m.group(3))
        key = attrs.get('property') or attrs.get('name')
        if key and 'content' in attrs and key.lower() not in meta:
            meta[key.lower()] = attrs['content']
    return meta


def ld_profile(page):
    """The ProfilePage node of the page's ld+json graphs, or None."""
    for block in re.findall(r'<script type="application/ld\+json">(.*?)</script>', page or '', re.S):
        try:
            data = json.loads(block)
        except ValueError:
            continue
        nodes = data.get('@graph', [data]) if isinstance(data, dict) else data
        for node in nodes if isinstance(nodes, list) else []:
            if isinstance(node, dict) and node.get('@type') == 'ProfilePage':
                return node
    return None


def kick_channel(page, slug):
    """The channel record in the Next.js payload of a kick.com channel page, or None.

    The page embeds the React Query cache as a JS string pushed onto
    self.__next_f; the "Channel info {slug}" query holds the channel.
    """
    key = re.compile(r'"queryKey":\["Channel","info",' + re.escape(json.dumps(slug)) + r'\]', re.I)
    for m in re.finditer(r'self\.__next_f\.push\((\[.*?\])\)</script>', page or '', re.S):
        if 'queryKey' not in m.group(1):
            continue
        try:
            chunk = json.loads(m.group(1))[1]
        except (ValueError, IndexError, TypeError):
            continue
        if not isinstance(chunk, str):
            continue
        found = key.search(chunk)
        if not found:
            continue
        start = chunk.find('"data":', found.end())
        if start < 0:
            continue
        try:
            data, _ = json.JSONDecoder().raw_decode(chunk, start + len('"data":'))
        except ValueError:
            continue
        if isinstance(data, dict):
            return data
    return None


def minecraft_textures(session):
    """(skin URL, cape URL) from a sessionserver profile."""
    for prop in session.get('properties') or []:
        if not isinstance(prop, dict) or prop.get('name') != 'textures':
            continue
        try:
            decoded = json.loads(base64.b64decode(prop.get('value') or ''))
        except (ValueError, TypeError):
            return None, None
        textures = decoded.get('textures') if isinstance(decoded, dict) else None
        if not isinstance(textures, dict):
            return None, None

        def url(kind):
            texture = textures.get(kind)
            return texture.get('url') if isinstance(texture, dict) else None

        return url('SKIN'), url('CAPE')
    return None, None


def parse_link(url):
    """Work out which gaming profile a link points to.

    Returns:
        tuple: (platform, kind, id), or None
    """
    url = (url or '').strip()
    if not url:
        return None
    if url.startswith('//'):
        url = 'https:' + url
    try:
        parsed = urllib.parse.urlparse(url if re.match(r'^https?://', url, re.I) else 'https://' + url)
        host = (parsed.hostname or '').lower()
    except ValueError:
        return None

    host = re.sub(r'^(?:www|m|web)\.', '', host)
    segs = [s for s in parsed.path.split('/') if s]
    if not segs:
        return None

    if host == 'steamcommunity.com' and len(segs) >= 2:
        if segs[0].lower() == 'id' and NAME_RE['steam'].match(segs[1]):
            return 'steam', 'vanity', segs[1]
        if segs[0].lower() == 'profiles' and STEAM_ID64_RE.match(segs[1]):
            return 'steam', 'id64', segs[1]
        return None

    if host == 'roblox.com':
        if re.match(r'^[a-z]{2}(?:-[a-z]{2})?$', segs[0], re.I) and len(segs) > 1:
            segs = segs[1:]
        if len(segs) >= 2 and segs[0].lower() == 'users' and re.match(r'^\d{1,12}$', segs[1]):
            if len(segs) == 2 or segs[2].lower() == 'profile':
                return 'roblox', 'id', segs[1]
        return None

    if host == 'namemc.com' and len(segs) >= 2 and segs[0].lower() == 'profile':
        ident = re.sub(r'\.\d+$', '', segs[1])
        uuid = ident.replace('-', '').lower()
        if len(ident) in (32, 36) and UUID_RE.match(uuid):
            return 'minecraft', 'uuid', uuid
        if NAME_RE['minecraft'].match(ident):
            return 'minecraft', 'name', ident
        return None

    if host == 'twitch.tv':
        login = segs[0]
        if NAME_RE['twitch'].match(login) and login.lower() not in RESERVED['twitch']:
            return 'twitch', 'login', login.lower()
        return None

    if host == 'kick.com':
        slug = segs[0]
        if KICK_SLUG_RE.match(slug) and slug.lower() not in RESERVED['kick']:
            return 'kick', 'slug', slug.lower()
        return None

    return None


class sfp_gamingprofiles(SpiderFootPlugin):

    meta = {
        'name': "Gaming Profiles",
        'summary': "Find and enrich Steam, Roblox, Minecraft, Twitch and Kick accounts for usernames and profile links.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Social Media"],
        'dataSource': {
            'website': "https://steamcommunity.com/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://create.roblox.com/docs/cloud/legacy/users/v1",
                "https://minecraft.wiki/w/Mojang_API",
                "https://dev.twitch.tv/docs/api/",
                "https://partner.steamgames.com/doc/webapi_overview",
            ],
            'favIcon': "https://steamcommunity.com/favicon.ico",
            'logo': "https://community.akamai.steamstatic.com/public/shared/images/header/logo_steam.svg",
            'description': "Looks up gaming accounts without an API key: Steam community profiles "
            "(the public ?xml=1 view: steamID64, persona, real name and location when public, member-since date, "
            "VAC and trade ban flags, groups), Roblox users (the public users API: id, display name, "
            "description, creation date, ban flag), Minecraft Java accounts (Mojang's public profile API: "
            "UUID and canonical name, optionally skin and cape), and Twitch and Kick channels "
            "(the public channel pages: bio, follower counts and linked social accounts).",
        }
    }

    opts = {
        'check_steam': True,
        'check_roblox': True,
        'check_minecraft': True,
        'check_twitch': True,
        'check_kick': True,
        'roblox_username_history': False,
        'minecraft_textures': False,
        'emit_human_name': True,
        'username_details': False,
        'max_links': 25,
        'min_username_length': 4,
        'max_usernames': 25,
        'max_content_profiles': 25,
    }

    optdescs = {
        'check_steam': "Look up Steam community profiles.",
        'check_roblox': "Look up Roblox users.",
        'check_minecraft': "Look up Minecraft Java accounts (Mojang API).",
        'check_twitch': "Look up Twitch channels.",
        'check_kick': "Look up Kick channels.",
        'roblox_username_history': "Also fetch a Roblox user's previous usernames (Roblox allows one such request per minute, so at most one is sent per minute).",
        'minecraft_textures': "Also fetch the skin and cape of Minecraft accounts (Mojang session server, tightly rate limited).",
        'emit_human_name': "Emit the real name a public Steam profile states as HUMAN_NAME when it looks like a person's name.",
        'username_details': "Also report the real name, location and linked sites of accounts found only because their name equals a USERNAME. "
        "Such matches are often other people who share the name, and other modules search and follow what is reported. "
        "Accounts linked from the target's pages always get these details.",
        'max_links': "Max links to report from each profile (Steam summary, Twitch and Kick social links).",
        'min_username_length': "Skip usernames shorter than this.",
        'max_usernames': "Max USERNAME events to look up per scan (each costs one or two requests per platform).",
        'max_content_profiles': "Max Steam profile links written in the text of the target's pages to look up per scan (0 disables).",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        # Request buckets (platforms or endpoints) rate limited or challenged for the rest of the scan.
        self.disabled = set()
        self.warned = set()
        self.usernames_checked = 0
        self.content_profiles = 0
        self.last_history_call = 0.0

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["USERNAME", "SOCIAL_MEDIA", "LINKED_URL_EXTERNAL", "TARGET_WEB_CONTENT"]

    def producedEvents(self):
        return ["ACCOUNT_EXTERNAL_OWNED", "SOCIAL_MEDIA", "HUMAN_NAME", "GEOINFO", "COUNTRY_NAME",
                "DESCRIPTION_ABSTRACT", "LINKED_URL_EXTERNAL", "USERNAME", "RAW_RIR_DATA"]

    # ---- plumbing ----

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
        self.error(msg)

    def disable(self, bucket, reason):
        self.disabled.add(bucket)
        self.warnOnce(f"disabled-{bucket}", f"{reason}; skipping further {bucket} lookups in this scan.")

    def fetch(self, bucket, url, body=None, accept=None):
        """Fetch a URL, handling outages, rate limits and challenges.

        Args:
            bucket (str): rate limit bucket ("steam", "roblox", "roblox_details", ...)
            url (str): URL
            body (dict): JSON body to POST
            accept (str): Accept header

        Returns:
            dict: fetchUrl response with an int 'status', or None
        """
        if bucket in self.disabled:
            return None

        headers = {}
        if accept:
            headers['Accept'] = accept
        kwargs = {'timeout': self.opts['_fetchtimeout'], 'useragent': self.opts['_useragent']}
        if body is not None:
            headers['Content-Type'] = 'application/json'
            kwargs['postData'] = json.dumps(body)
        if headers:
            kwargs['headers'] = headers

        res = self.sf.fetchUrl(url, **kwargs)
        if not res or res.get('code') is None:
            self.debug(f"No response for {url}")
            return None

        try:
            status = int(res['code'])
        except (TypeError, ValueError):
            self.debug(f"Unparseable HTTP status {res['code']} for {url}")
            return None

        resHeaders = res.get('headers') or {}
        content = res.get('content') or ''
        if isinstance(content, bytes):
            # fetchUrl returns bytes when the body is neither valid UTF-8 nor ASCII.
            content = content.decode('utf-8', errors='replace')
        res['content'] = content

        if status == 429 or resHeaders.get('x-minecraft-rate-limit-result') == 'OVER_LIMIT':
            self.disable(bucket, f"{bucket} rate limited this host (HTTP {status}, retry-after {resHeaders.get('retry-after')})")
            return None

        if resHeaders.get('cf-mitigated') == 'challenge' or '<title>Just a moment...</title>' in content[:4096]:
            self.disable(bucket, f"{bucket} answered {url} with a bot challenge (HTTP {status})")
            return None

        if status >= 500:
            self.debug(f"HTTP {status} for {url}")
            return None

        res['status'] = status
        return res

    def unexpected(self, bucket, url, why):
        self.warnOnce(f"unexpected-{bucket}", f"Unexpected reply from {url} ({why}); not treated as 'not found'.")

    def loadJson(self, bucket, res):
        try:
            data = json.loads(res.get('content') or '')
        except ValueError:
            self.unexpected(bucket, res.get('realurl'), f"HTTP {res['status']}, not JSON")
            return None
        return data

    def usableUsername(self, username):
        if not username or '@' in username or ' ' in username or username.isdigit():
            return False
        name = username.lower()
        if name in STOPLIST or name in self.opts.get('_genericusers', '').split(','):
            return False
        return len(name) >= int(self.opts['min_username_length'])

    # ---- events ----

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {event.module}")

        # Profiles found inside this module's own output (Twitch sameAs, Steam summaries,
        # names emitted from profile ids) are not fetched, so lookups never fan out.
        if self.isRecursive(event):
            self.debug(f"Not following {eventName} {eventData[:100]}: derived from this module's own output")
            return

        if eventName == "USERNAME":
            self.handleUsername(eventData.strip(), event)
            return

        if eventName == "SOCIAL_MEDIA":
            try:
                network, url = eventData.split(": ", 1)
            except ValueError:
                return
            if network.strip().lower() not in NETWORKS:
                return
            link = parse_link(url.replace("<SFURL>", "").replace("</SFURL>", ""))
            if link:
                self.lookup(*link, event, 'social')
            return

        if eventName == "LINKED_URL_EXTERNAL":
            link = parse_link(eventData)
            if link:
                self.lookup(*link, event, 'link')
            return

        if eventName == "TARGET_WEB_CONTENT":
            self.handleContent(eventData, event)

    def handleUsername(self, username, event):
        if not self.usableUsername(username):
            self.debug(f"Skipping username {username}")
            return

        if self.seen(f"username:{username.lower()}"):
            return

        if self.usernames_checked >= int(self.opts['max_usernames']):
            self.debug(f"Skipping {username}: max_usernames reached")
            return
        self.usernames_checked += 1

        for platform, kind in (('steam', 'vanity'), ('roblox', 'name'), ('minecraft', 'name'),
                               ('twitch', 'login'), ('kick', 'slug')):
            if not NAME_RE[platform].match(username):
                continue
            # kick.com serves feature pages (or a JSON stub) at its reserved paths. Twitch's reserved
            # paths are only ambiguous inside links: twitch.tv/videos, for one, is a real channel.
            if platform == 'kick' and username.lower() in RESERVED['kick']:
                continue
            self.lookup(platform, kind, username, event, 'username')

    def handleContent(self, content, event):
        """Look up Steam profile links written as plain text in the target's pages."""
        if not content or int(self.opts['max_content_profiles']) <= 0:
            return

        # Profiles in link attributes reach sfp_social as LINKED_URL_EXTERNAL, which reports them
        # as SOCIAL_MEDIA; the same profile shown as anchor text or named again in the text is left to it.
        linked = set()
        for m in LINK_ATTR_RE.finditer(content):
            link = parse_link(html.unescape(m.group(1) or m.group(2) or m.group(3) or ''))
            if link and link[0] == 'steam':
                linked.add((link[1], link[2].lower()))
        text = LINK_ATTR_RE.sub(' ', content)

        for m in STEAM_TEXT_RE.finditer(text):
            if self.content_profiles >= int(self.opts['max_content_profiles']):
                self.debug("max_content_profiles reached")
                return
            kind, ident = ('vanity', m.group(1)) if m.group(1) else ('id64', m.group(2))
            if (kind, ident.lower()) in linked or f"steam:{kind}:{ident.lower()}" in self.results:
                continue
            self.content_profiles += 1
            self.lookup('steam', kind, ident, event, 'content')

    def lookup(self, platform, kind, ident, event, mode):
        """Look up one account and report it.

        Args:
            platform (str): steam, roblox, minecraft, twitch or kick
            kind (str): what ident is (vanity, id64, name, id, uuid, login, slug)
            ident (str): the name or id
            event (SpiderFootEvent): event it came from
            mode (str): username (a USERNAME), social (a SOCIAL_MEDIA event), link (a
                LINKED_URL_EXTERNAL) or content (text of a target page)
        """
        if not self.opts.get(f"check_{platform}", True):
            return

        if self.seen(f"{platform}:{kind}:{ident.lower()}"):
            return

        profile = getattr(self, f"fetch_{platform}")(kind, ident, mode == 'username')
        if not profile:
            return

        # One account can be reached by several names and ids: record them all so
        # later links or usernames for the same account are not fetched again.
        for aliasKind, alias in profile['aliases']:
            self.results[f"{platform}:{aliasKind}:{alias.lower()}"] = True
        if self.seen(f"{platform}:account:{profile['id'].lower()}"):
            return

        self.report(platform, profile, event, mode, kind, ident)

    def report(self, platform, profile, event, mode, kind, ident):
        site = SITE[platform]
        url = profile['url']

        # sfp_social reports the links in href attributes (and their names); this module
        # reports the profiles written in page text, and links to any UNCOVERED platform.
        ownSocial = mode == 'content' or (mode == 'link' and platform in UNCOVERED)

        parent = event
        if mode == 'username':
            # The name as looked up, not the platform's spelling of it or its id (see sfp_accounts.py).
            parent = SpiderFootEvent("ACCOUNT_EXTERNAL_OWNED", SpiderFootHelpers.accountEventData(platform, ident),
                                     self.__name__, event)
            self.notifyListeners(parent)
        elif ownSocial:
            parent = SpiderFootEvent("SOCIAL_MEDIA", f"{site}: <SFURL>{url}</SFURL>", self.__name__, event)
            self.notifyListeners(parent)

        def emit(eventType, data):
            self.notifyListeners(SpiderFootEvent(eventType, data, self.__name__, parent))

        label = f"{profile['name']} ({profile['id']})" if profile['name'] != profile['id'] else profile['id']

        # The account's name, when the link only carried an id or nobody else reports the link.
        if mode != 'username' and profile.get('username') and (ownSocial or kind in ('id64', 'id', 'uuid')):
            emit("USERNAME", profile['username'])

        # A USERNAME match may be someone else with the same name: their real name, location and
        # links would be attributed to the target and searched or followed by other modules.
        details = mode != 'username' or self.opts['username_details']

        if details and profile.get('human_name') and self.opts['emit_human_name']:
            emit("HUMAN_NAME", profile['human_name'])

        if details and profile.get('location'):
            emit("GEOINFO", profile['location'])
            # Steam spells some countries differently ("Türkiye"): the helper knows the other names.
            country = SpiderFootHelpers.countryNameFromName(profile['location'].split(',')[-1])
            if country:
                emit("COUNTRY_NAME", country)

        if profile.get('description'):
            emit("DESCRIPTION_ABSTRACT", f"{site} profile {label}: {profile['description']}")

        if profile.get('created'):
            emit("DESCRIPTION_ABSTRACT", f"{site} account {label} created {profile['created']}")

        for link in (profile.get('links', []) if details else [])[:int(self.opts['max_links'])]:
            emit("LINKED_URL_EXTERNAL", link)

        emit("RAW_RIR_DATA", json.dumps(profile['raw'], ensure_ascii=False))

    # ---- platforms ----

    def fetch_steam(self, kind, ident, fromUsername):
        path = f"id/{ident}" if kind == 'vanity' else f"profiles/{ident}"
        url = f"https://steamcommunity.com/{path}?xml=1"
        res = self.fetch('steam', url)
        if not res:
            return None

        if res['status'] != 200:
            self.unexpected('steam', url, f"HTTP {res['status']}")
            return None

        try:
            data = parse_steam_xml(res.get('content'))
        except Unexpected as e:
            self.unexpected('steam', url, str(e))
            return None

        if data is None:
            self.debug(f"No Steam profile for {path}")
            return None

        custom = data['custom_url']
        public = data['privacy'] == 'public'
        if fromUsername and (public or custom) and custom.lower() != ident.lower():
            self.debug(f"Steam profile for {ident} has custom URL {custom!r}, skipping")
            return None

        id64 = data['steamid64']
        member_since = data['member_since']
        try:
            created = datetime.datetime.strptime(member_since, '%B %d, %Y').strftime('%Y-%m-%d')
        except ValueError:
            created = member_since

        description = clean_text(data['summary'])
        if description == 'No information given.':
            description = ''

        links = [link for link in steam_summary_links(data['summary'])
                 if not re.match(r'^https?://(?:www\.)?steamcommunity\.com/(?:id|profiles)/', link, re.I)]

        realname = data['realname'] if public and looks_like_name(data['realname']) else None

        return {
            'id': id64,
            'name': custom or data['persona'] or id64,
            'url': f"https://steamcommunity.com/id/{custom}" if custom else f"https://steamcommunity.com/profiles/{id64}",
            'aliases': [('id64', id64)] + ([('vanity', custom)] if custom else []),
            'username': custom or None,
            'human_name': realname,
            'location': data['location'] if public else '',
            'description': description,
            'created': created,
            'links': links,
            'raw': {
                'steamid64': id64,
                'persona': data['persona'],
                'custom_url': custom or None,
                'privacy': data['privacy'],
                'member_since': member_since or None,
                'vac_banned': data['vac_banned'],
                'trade_ban': data['trade_ban'],
                'limited': data['limited'],
                'groups': data['groups'],
            },
        }

    def fetch_roblox(self, kind, ident, fromUsername):
        lookupName = None
        if kind == 'name':
            url = "https://users.roblox.com/v1/usernames/users"
            res = self.fetch('roblox', url, body={'usernames': [ident], 'excludeBannedUsers': False},
                             accept='application/json')
            if not res:
                return None
            data = self.loadJson('roblox', res)
            if data is None:
                return None
            if res['status'] != 200 or not isinstance(data, dict) or not isinstance(data.get('data'), list):
                self.unexpected('roblox', url, f"HTTP {res['status']}")
                return None

            match = None
            for user in data['data']:
                if not isinstance(user, dict) or str(user.get('requestedUsername', '')).lower() != ident.lower():
                    continue
                if str(user.get('name', '')).lower() != ident.lower():
                    # Roblox would have matched a previous name: a different account now.
                    self.debug(f"Roblox matched {ident} to {user.get('name')}, skipping")
                    continue
                match = user
            if not match or not str(match.get('id', '')).isdigit():
                self.debug(f"No Roblox user named {ident}")
                return None
            userId = str(match['id'])
            lookupName = match.get('name')
            if self.seen(f"roblox:id:{userId}"):
                return None
        else:
            userId = ident

        details = {}
        url = f"https://users.roblox.com/v1/users/{userId}"
        res = self.fetch('roblox_details', url, accept='application/json')
        if res:
            data = self.loadJson('roblox_details', res)
            if res['status'] == 200 and isinstance(data, dict) and str(data.get('id')) == userId:
                details = data
            elif res['status'] in (400, 404):
                self.debug(f"Roblox user {userId} does not exist")
                if not lookupName:
                    return None
            elif data is not None:
                self.unexpected('roblox_details', url, f"HTTP {res['status']}")

        name = details.get('name') or lookupName
        if not name:
            # Only the id is known (a link whose details call failed).
            return None

        previous = None
        if self.opts['roblox_username_history']:
            previous = self.robloxHistory(userId)

        created = str(details.get('created') or '')[:10] or None
        return {
            'id': userId,
            'name': name,
            'url': f"https://www.roblox.com/users/{userId}/profile",
            'aliases': [('id', userId), ('name', name)],
            'username': name,
            'description': clean_text(details.get('description')),
            'created': created,
            'raw': {
                'id': int(userId),
                'name': name,
                'displayName': details.get('displayName'),
                'created': details.get('created'),
                'isBanned': details.get('isBanned'),
                'verified': details.get('hasVerifiedBadge'),
                'previous_names': previous,
            },
        }

    def robloxHistory(self, userId):
        """Previous usernames, or None when not fetched (Roblox allows one call per minute)."""
        if time.time() - self.last_history_call < 60:
            self.debug(f"Skipping Roblox username history for {userId}: one call per minute")
            return None
        self.last_history_call = time.time()

        url = f"https://users.roblox.com/v1/users/{userId}/username-history?limit=10&sortOrder=Asc"
        res = self.fetch('roblox_history', url, accept='application/json')
        if not res:
            return None
        data = self.loadJson('roblox_history', res)
        if res['status'] != 200 or not isinstance(data, dict) or not isinstance(data.get('data'), list):
            if data is not None:
                self.unexpected('roblox_history', url, f"HTTP {res['status']}")
            return None
        return [str(n.get('name')) for n in data['data'] if isinstance(n, dict) and n.get('name')]

    def fetch_minecraft(self, kind, ident, fromUsername):
        if kind == 'uuid':
            session = self.minecraftSession(ident)
            if not session:
                return None
            uuid, name = ident, session.get('name')
            if not name:
                return None
        else:
            url = f"https://api.mojang.com/users/profiles/minecraft/{ident}"
            res = self.fetch('minecraft', url, accept='application/json')
            if not res:
                return None
            if res['status'] in (204, 404):
                self.debug(f"No Minecraft account named {ident}")
                return None
            data = self.loadJson('minecraft', res)
            if data is None:
                return None
            if res['status'] != 200 or not isinstance(data, dict) or not UUID_RE.match(str(data.get('id', ''))):
                self.unexpected('minecraft', url, f"HTTP {res['status']}")
                return None
            uuid, name = data['id'], str(data.get('name') or '')
            if name.lower() != ident.lower():
                self.debug(f"Mojang returned {name} for {ident}, skipping")
                return None
            session = self.minecraftSession(uuid) if self.opts['minecraft_textures'] else None

        skin, cape = minecraft_textures(session) if session else (None, None)
        return {
            'id': uuid,
            'name': name,
            # Mojang shows no profile pages; NameMC is the viewer account-sites.json names for Minecraft.
            'url': f"https://namemc.com/profile/{name}",
            'aliases': [('uuid', uuid), ('name', name)],
            'username': name,
            'raw': {'uuid': uuid, 'name': name, 'skin': skin, 'cape': cape},
        }

    def minecraftSession(self, uuid):
        url = f"https://sessionserver.mojang.com/session/minecraft/profile/{uuid}"
        res = self.fetch('minecraft_session', url, accept='application/json')
        if not res:
            return None
        if res['status'] == 204:
            self.debug(f"No Minecraft account with UUID {uuid}")
            return None
        data = self.loadJson('minecraft_session', res)
        if res['status'] != 200 or not isinstance(data, dict) or data.get('id') != uuid:
            if data is not None:
                self.unexpected('minecraft_session', url, f"HTTP {res['status']}")
            return None
        return data

    def fetch_twitch(self, kind, ident, fromUsername):
        login = ident.lower()
        url = f"https://www.twitch.tv/{login}"
        res = self.fetch('twitch', url)
        if not res:
            return None

        page = res.get('content') or ''
        meta = parse_meta(page)
        ogType = meta.get('og:type')
        if res['status'] == 200 and ogType == 'website' and 'og:profile:username' not in meta:
            self.debug(f"No Twitch channel {login}")
            return None
        if res['status'] != 200 or ogType != 'profile' or not meta.get('og:profile:username'):
            self.unexpected('twitch', url, f"HTTP {res['status']}, og:type {ogType}")
            return None
        if meta['og:profile:username'].lower() != login:
            self.debug(f"Twitch page for {login} is for {meta['og:profile:username']}, skipping")
            return None

        node = ld_profile(page) or {}
        person = node.get('mainEntity') if isinstance(node.get('mainEntity'), dict) else {}
        stats = person.get('interactionStatistic') if isinstance(person.get('interactionStatistic'), dict) else {}
        sameAs = [u for u in person.get('sameAs') or [] if isinstance(u, str) and re.match(r'^https?://', u)]
        displayName = person.get('name') or login

        return {
            'id': login,
            'name': login,
            'url': f"https://www.twitch.tv/{login}",
            'aliases': [('login', login)],
            'username': login,
            'description': clean_text(person.get('description')),
            'links': sameAs,
            'raw': {
                'login': login,
                'display_name': displayName,
                'followers': stats.get('userInteractionCount'),
                'sameAs': sameAs,
            },
        }

    def fetch_kick(self, kind, ident, fromUsername):
        slug = ident.lower()
        url = f"https://kick.com/{slug}"
        res = self.fetch('kick', url)
        if not res:
            return None

        page = res.get('content') or ''
        if res['status'] == 403:
            self.disable('kick', f"kick answered {url} with HTTP 403")
            return None
        if res['status'] == 404 and 'Channel Not Found' in page:
            self.debug(f"No Kick channel {slug}")
            return None

        meta = parse_meta(page)
        title = re.match(r'^(.+?) Live Stream - Watch Live on KICK$', meta.get('og:title', ''))
        if res['status'] != 200 or not title:
            self.unexpected('kick', url, f"HTTP {res['status']}, og:title {meta.get('og:title', '')[:60]!r}")
            return None

        pageUrl = meta.get('og:url') or ''
        canonical = parse_link(pageUrl) if pageUrl else None
        if canonical and canonical[2].replace('-', '_') != slug.replace('-', '_'):
            self.debug(f"Kick page for {slug} is for {pageUrl}, skipping")
            return None

        channel = kick_channel(page, slug) or {}
        user = channel.get('user') if isinstance(channel.get('user'), dict) else {}
        node = ld_profile(page) or {}
        person = node.get('mainEntity') if isinstance(node.get('mainEntity'), dict) else {}

        followers = channel.get('followers_count')
        if followers is None:
            m = re.search(r'([\d.,]+[KM]?) followers', meta.get('og:description', ''))
            followers = m.group(1) if m else None

        socials = {}
        links = []
        for network, build in KICK_SOCIALS.items():
            handle = user.get(network)
            if not isinstance(handle, str) or not handle.strip():
                continue
            handle = handle.strip()
            if re.match(r'^https?://', handle, re.I):
                link = handle
            elif re.search(r'\.[a-z]{2,6}$', handle, re.I) or not re.match(r'^@?[\w.-]{1,64}$', handle):
                # "kick.com" and the like: not a handle.
                continue
            else:
                link = build(handle)
            socials[network] = handle
            links.append(link)

        name = user.get('username') or person.get('name') or title.group(1)
        return {
            'id': slug,
            'name': slug,
            'url': f"https://kick.com/{slug}",
            'aliases': [('slug', slug)],
            'username': slug,
            'description': clean_text(user.get('bio') or node.get('description') or person.get('description')),
            'links': links,
            'raw': {
                'slug': slug,
                'name': name,
                'followers': followers,
                'verified': channel.get('verified'),
                'is_banned': channel.get('is_banned'),
                'socials': socials,
            },
        }

# End of sfp_gamingprofiles class
