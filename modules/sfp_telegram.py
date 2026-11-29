# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_telegram
# Purpose:      Identify Telegram users, bots, channels and groups from their
#               public t.me pages and read public channel previews. With an
#               operator-supplied Bot API token, also read public channels,
#               supergroups and bots through the official getChat method.
#
# Created:     2026-11-29
# Licence:     MIT
# -------------------------------------------------------------------------------

import html
import json
import re
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin

BOT_API = "https://api.telegram.org"

# Bot API tokens are "<bot id>:<secret>" (core.telegram.org/bots/api#authorizing-your-bot). The
# token is part of the URL path, so anything that could change the path or query is refused.
# Used with fullmatch, and [0-9] rather than \d: \d also takes Arabic-Indic or full-width digits,
# which requests percent-encodes, and urllib3 quotes that encoded path in its errors where
# sflib's /bot<token>/ mask cannot see it.
BOT_TOKEN_RE = re.compile(r'[0-9]{1,20}:[A-Za-z0-9_-]{20,64}')

# getChat accepts @username for channels, supergroups and bots; for a user it answers "chat
# not found" (telegram-bot-api Client.cpp, TdOnCheckChatCallback), so users are never sent.
BOT_API_KINDS = ('channel', 'group', 'bot', 'chat')

# The ChatFullInfo fields that are kept. Everything else is dropped, including what an admin
# bot could see (invite_link, permissions, pinned_message) and private-chat details.
BOT_API_FIELDS = ('id', 'type', 'title', 'username', 'description', 'bio', 'linked_chat_id')

NAME = r'[A-Za-z][A-Za-z0-9_]{3,31}'

# t.me/{name}, t.me/s/{name}, t.me/{name}/{post}; telegram.me and telegram.dog serve the same pages.
LINK_RE = re.compile(
    r'(?<![A-Za-z0-9.-])(?:https?://)?(?:www\.)?(?:t\.me|telegram\.me|telegram\.dog)/(?:s/)?(' + NAME + r')(?:/(\d+))?(?![A-Za-z0-9_])',
    re.I)
# {name}.t.me redirects to t.me/{name}. Not after "@" (an email address), and a full stop
# that ends a sentence is allowed after it.
SUB_RE = re.compile(r'(?<![A-Za-z0-9.@-])(?:https?://)?(' + NAME + r')\.t\.me(?![A-Za-z0-9-])(?!\.[A-Za-z0-9])', re.I)
RESOLVE_RE = re.compile(r'tg://resolve\?domain=(' + NAME + r')(?![A-Za-z0-9_])', re.I)
# Private group invites. t.me/+<digits> are phone number links and are never resolved.
INVITE_RE = re.compile(
    r'(?<![A-Za-z0-9.-])(?:https?://)?(?:t\.me|telegram\.me|telegram\.dog)/(?:joinchat/|\+)([A-Za-z0-9_-]{16,64})(?![A-Za-z0-9_-])',
    re.I)

# First path segments that are Telegram features, not accounts.
RESERVED = {
    'joinchat', 'addstickers', 'addemoji', 'addtheme', 'addlist', 'share', 'proxy', 'socks', 'login',
    'setlanguage', 'confirmphone', 'contact', 'invoice', 'boost', 'giftcode', 'iv', 'bg', 'nft', 'premium',
}

STOPLIST = {'admin', 'root', 'test', 'user', 'info', 'support', 'contact', 'webmaster', 'null', 'none'}

HREF_ATTR_RE = re.compile(r"""\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.I)

# Words that make a display name an organisation's rather than a person's (English and Turkish).
NOT_PERSON_WORDS = {
    'admin', 'agency', 'bot', 'channel', 'chat', 'club', 'community', 'company', 'crypto', 'group', 'help', 'inc',
    'info', 'ltd', 'media', 'news', 'official', 'service', 'services', 'shop', 'store', 'studio', 'support', 'team',
    'telegram', 'destek', 'ekibi', 'grubu', 'haber', 'haberleri', 'kanal', 'kanalı', 'mağaza', 'resmi',
}

# t.me page
TITLE_RE = re.compile(r'<div class="tgme_page_title"[^>]*>\s*<span dir="auto">(.*?)</span>', re.S)
KIND_RE = re.compile(r'<title>Telegram: (Contact|Launch|View|Join) ')
EXTRA_RE = re.compile(r'<div class="tgme_page_extra">(.*?)</div>', re.S)
COUNT_RE = re.compile(r'^([\d\s ]+?)\s+(subscribers?|members?|monthly users?)(?:,\s*([\d\s ]+?)\s+online)?', re.I)
DESC_RE = re.compile(r'<div class="tgme_page_description[^"]*"[^>]*>(.*?)</div>', re.S)
PHOTO_RE = re.compile(r'<img class="tgme_page_photo_image" src="(https://cdn\d?\.telesco\.pe/[^"]+)"')
APPURL_RE = re.compile(r'<meta name="twitter:app:url:iphone" content="tg://resolve\?domain=([A-Za-z0-9_]+)"')

# t.me/s/ channel preview
POST_RE = re.compile(r'data-post="([A-Za-z0-9_]+)/(\d+)"')
DATE_RE = re.compile(r'<a class="tgme_widget_message_date" href="([^"]+)"><time datetime="([^"]+)"')
TEXT_RE = re.compile(
    r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)'
    r'(?=<div class="tgme_widget_message_(?:footer|reactions)|<div class="tgme_widget_message_link_preview)',
    re.S)
HREF_RE = re.compile(r'href="(https?://[^"]+)"')
PLAIN_URL_RE = re.compile(r'https?://[^\s<>"\']+')

TELEGRAM_HOSTS = {'t.me', 'www.t.me', 'telegram.me', 'www.telegram.me', 'telegram.dog', 'www.telegram.dog'}


def scan(regex, text):
    """Yield regex matches that are not a path segment of some other host."""
    for m in regex.finditer(text):
        start = m.start()
        if start and text[start - 1] == '/' and text[max(0, start - 2):start] != '//':
            continue
        yield m


def clean(fragment):
    """HTML fragment to plain text."""
    text = re.sub(r'<br\s*/?>', '\n', fragment or '', flags=re.I)
    text = html.unescape(re.sub(r'<[^>]+>', '', text))
    text = re.sub(r'[ \t ]+', ' ', text)
    return re.sub(r'\s*\n\s*', '\n', text).strip()


def number(text):
    digits = re.sub(r'\D', '', text or '')
    return int(digits) if digits else None


def looks_like_person(title):
    """2 to 4 capitalised words of letters (Unicode aware, so Turkish names such as Çağrı Öztürk pass).

    All-caps words and organisation words (Support, Team, Destek...) are not a person's name.
    """
    words = title.split(' ')
    if not 2 <= len(words) <= 4:
        return False
    for word in words:
        if len(word) < 2 or not word[0].isupper() or not word[0].isalpha():
            return False
        if not all(c.isalpha() or c in "'-" for c in word):
            return False
        if not any(c.islower() for c in word[1:]):
            return False
        if word.lower() in NOT_PERSON_WORDS:
            return False
    return True


class sfp_telegram(SpiderFootPlugin):

    meta = {
        'name': "Telegram",
        'summary': "Identify Telegram users, bots, channels and groups and read public channel previews.",
        'flags': ["apikey-optional"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Social Media"],
        'dataSource': {
            'website': "https://telegram.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://core.telegram.org/api/links",
                "https://core.telegram.org/bots/api#making-requests",
                "https://core.telegram.org/bots/api#getchat",
                "https://core.telegram.org/bots/api#chatfullinfo",
            ],
            'apiKeyInstructions': [
                "Open Telegram and start a chat with @BotFather (https://t.me/BotFather), Telegram's official bot for creating bots",
                "Send /newbot and follow the prompts to choose a display name and a username ending in 'bot'",
                "BotFather replies with the bot's token, which looks like 123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11; copy it",
                "The bot is never added to any chat and needs no privileges: getChat reads public channels, "
                "supergroups and bots by @username",
                "Keep the token secret (/revoke in @BotFather replaces it). SpiderFoot sends it only to "
                "https://api.telegram.org in the official /bot<token>/ URL form and masks it in logs",
            ],
            'favIcon': "https://telegram.org/favicon.ico",
            'logo': "https://telegram.org/img/t_logo.png",
            'description': "Telegram is a cloud-based messaging service with public usernames for users, "
            "bots, channels and groups. Every public username has a t.me page showing its display name, "
            "kind, subscriber or member count and bio, and public channels have a web preview of their "
            "latest posts at t.me/s/. With an optional Bot API token, public channels, supergroups and bots "
            "are also read through the official getChat method, which adds the numeric chat id, the chat type, "
            "the linked discussion group or channel and every active username.",
        }
    }

    opts = {
        'api_key': '',
        'check_usernames': True,
        'fetch_channel_posts': True,
        'max_preview_pages': 1,
        'max_post_links': 50,
        'emit_human_name': True,
        'username_details': False,
        'min_username_length': 4,
        'max_bot_lookups': 50,
    }

    optdescs = {
        'api_key': "Telegram Bot API token from @BotFather (optional). With it, public channels, groups and bots found on "
        "t.me are also read with the official getChat method. t.me stays the source of every finding; the token is "
        "masked in logs.",
        'check_usernames': "Check whether a USERNAME is a public Telegram account, bot, channel or group.",
        'fetch_channel_posts': "Read the public post preview (t.me/s/) of channels.",
        'max_preview_pages': "Max pages of a channel's post preview to read (about 20 posts each).",
        'max_post_links': "Max links from a channel's posts to report as LINKED_URL_EXTERNAL.",
        'emit_human_name': "Emit the display name of user accounts as HUMAN_NAME when it looks like a person's name.",
        'username_details': "Also report the real name, location and linked sites of accounts found only because their name equals a USERNAME. "
        "Such matches are often other people who share the name, and other modules search and follow what is reported. "
        "Accounts linked from the target's pages always get these details.",
        'min_username_length': "Skip usernames shorter than this.",
        'max_bot_lookups': "Max Bot API getChat requests per scan.",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.disabled = False
        self.warned = set()
        self.botDisabled = False
        self.botLookups = 0
        # Details held back from username-only matches, by lower-cased name, until the
        # same account turns up linked from the target's pages.
        self.withheld = dict()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

        # The Bot API token, when one is set and has the form BotFather issues. An operator
        # may paste it with the "bot" prefix it takes in the URL.
        self.botToken = None
        self.botTokenMalformed = False
        token = str(self.opts.get('api_key') or '').strip()
        if token[:3].lower() == 'bot' and BOT_TOKEN_RE.fullmatch(token[3:]):
            token = token[3:]
        if token:
            if BOT_TOKEN_RE.fullmatch(token):
                self.botToken = token
            else:
                self.botTokenMalformed = True

    def watchedEvents(self):
        return ["USERNAME", "SOCIAL_MEDIA", "LINKED_URL_EXTERNAL", "TARGET_WEB_CONTENT"]

    def producedEvents(self):
        return ["ACCOUNT_EXTERNAL_OWNED", "SOCIAL_MEDIA", "HUMAN_NAME", "DESCRIPTION_ABSTRACT",
                "LINKED_URL_EXTERNAL", "RAW_RIR_DATA"]

    def seen(self, key):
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
        """Mask the Bot API token in text that is about to be logged."""
        text = str(text)
        if self.botToken:
            text = text.replace(self.botToken, 'XXX')
        return self.sf.removeUrlCreds(text)

    def getChat(self, name):
        """Call the Bot API getChat method for a public @username.

        Args:
            name (str): username, as the t.me page spells it

        Returns:
            dict: the ChatFullInfo object, or None
        """
        if not self.botToken:
            if self.botTokenMalformed:
                self.warnOnce('bot-format', "The Telegram Bot API token option is not in the <digits>:<secret> form "
                              "BotFather issues; not using the Bot API in this scan.")
            return None

        if self.botDisabled:
            return None

        if self.botLookups >= int(self.opts['max_bot_lookups']):
            if 'bot-cap' not in self.warned:
                self.warned.add('bot-cap')
                self.debug("max_bot_lookups reached; no more Bot API lookups in this scan")
            return None

        self.botLookups += 1
        # The official URL form. sflib masks /bot<token>/ in its own log lines, and this
        # module only ever logs the method and the @username, never the URL.
        url = f"{BOT_API}/bot{self.botToken}/getChat?" + urllib.parse.urlencode({'chat_id': f"@{name}"})

        for attempt in range(2):
            res = self.sf.fetchUrl(url, timeout=self.opts['_fetchtimeout'], useragent=self.opts['_useragent'],
                                   headers={'Accept': 'application/json'})

            if not res or res['code'] is None:
                self.debug(f"No response from the Telegram Bot API for getChat @{name}")
                return None

            if not self.fromHost(res.get('realurl') or url, ('api.telegram.org',)):
                # Whatever another host (or plain HTTP) answered is not the Bot API's. (The
                # redirect target is not logged: it could repeat the token-bearing path.)
                self.botDisabled = True
                self.warnOnce('bot-redirect', "The Telegram Bot API request was redirected to another host or to plain "
                              "HTTP; ignoring the reply and not using the Bot API for the rest of this scan. t.me lookups carry on.")
                return None

            code = int(res['code'])

            if (res.get('headers') or {}).get('cf-mitigated'):
                # A challenge is never solved or worked around.
                self.botDisabled = True
                self.warnOnce('bot-challenge', f"The Telegram Bot API answered with a challenge (HTTP {code}); SpiderFoot "
                              "does not solve challenges, so the Bot API is not used for the rest of this scan. t.me lookups carry on.")
                return None

            if code >= 500:
                self.debug(f"The Telegram Bot API returned HTTP {code} for getChat @{name}")
                return None

            try:
                data = json.loads(res['content'] or '')
            except (TypeError, ValueError):
                data = None

            if not isinstance(data, dict) or not isinstance(data.get('ok'), bool):
                # A proxy, captive portal or block page instead of the Bot API.
                self.botDisabled = True
                self.warnOnce('bot-unexpected', f"Unexpected non-JSON reply (HTTP {code}) from the Telegram Bot API; "
                              "not using the Bot API for the rest of this scan. t.me lookups carry on.")
                return None

            description = str(data.get('description') or '')[:200]

            if code == 429:
                params = data.get('parameters') if isinstance(data.get('parameters'), dict) else {}
                retry = params.get('retry_after')
                if retry is None:
                    retry = (res.get('headers') or {}).get('retry-after')
                try:
                    retry = float(retry)
                except (TypeError, ValueError):
                    retry = None

                if attempt == 0 and retry is not None and 0 <= retry <= 5:
                    time.sleep(retry)
                    continue

                self.botDisabled = True
                wait = f"{retry:g}" if retry is not None else "an unknown number of"
                self.warnOnce('bot-429', f"The Telegram Bot API rate limited getChat (retry after {wait} seconds); "
                              "not using the Bot API for the rest of this scan. t.me lookups carry on.")
                return None

            if code in (401, 404):
                # 401: wrong or revoked token; 404: a token the API cannot parse. Both stop only
                # the Bot API path.
                self.botDisabled = True
                self.warnOnce(f'bot-{code}', f"The Telegram Bot API refused the token (HTTP {code}: {description}); "
                              "not using the Bot API for the rest of this scan. t.me lookups carry on.")
                return None

            if code != 200 or not data['ok']:
                # 403 is about this chat only (telegram-bot-api check_chat_access: "bot was kicked
                # from the channel chat", "bot is not a member of the supergroup chat"), not the token.
                # 400 "Bad Request: chat not found" and the like: nothing to add for this name.
                self.debug(f"The Telegram Bot API has no chat for @{name}: HTTP {code} {description}")
                return None

            result = data.get('result')
            if not isinstance(result, dict):
                self.debug(f"Unexpected getChat result for @{name}")
                return None

            return result

        return None

    def botApiInfo(self, result, name):
        """Keep the public fields of a ChatFullInfo that is about this name.

        Args:
            result (dict): ChatFullInfo from getChat
            name (str): username that was asked for

        Returns:
            dict: kept fields, or None when the chat is about another name
        """
        active = result.get('active_usernames')
        active = [u for u in active if isinstance(u, str)] if isinstance(active, list) else []
        names = {n.lower() for n in [result.get('username')] + active if isinstance(n, str)}
        if name.lower() not in names:
            self.debug(f"getChat for @{name} returned another chat; ignoring it")
            return None

        info = {}
        for key in BOT_API_FIELDS:
            value = result.get(key)
            if isinstance(value, bool) or value is None:
                continue
            if isinstance(value, int):
                info[key] = value
            elif isinstance(value, str) and value.strip():
                info[key] = value.strip()[:1000]
        if active:
            info['active_usernames'] = active
        return info

    @staticmethod
    def validName(name):
        # fullmatch: "$" would let a trailing newline through. NAME has no re.I here, so the
        # non-ASCII letters that re.I matches in links (İ, ı, ſ, the Kelvin sign) are refused.
        if not name or not re.fullmatch(NAME, name) or name.endswith('_'):
            return False
        return name.lower() not in RESERVED

    @staticmethod
    def fromHost(url, hosts):
        """True when url is https on the default port of one of hosts."""
        try:
            parsed = urllib.parse.urlparse(url or '')
            port = parsed.port
        except ValueError:
            return False
        return parsed.scheme == 'https' and (parsed.hostname or '').lower() in hosts and port in (None, 443)

    def namesInUrl(self, url):
        """Telegram usernames and invite hashes a single link points to."""
        url = url.strip()
        names, invites = [], []

        m = INVITE_RE.match(url)
        if m:
            invites.append(m.group(1))
            return names, invites

        m = LINK_RE.match(url) or SUB_RE.match(url) or RESOLVE_RE.match(url)
        if m and m.group(1).lower() != 'www':
            names.append(m.group(1))

        return names, invites

    def namesInContent(self, content):
        # http(s) links in href attributes reach the module as LINKED_URL_EXTERNAL, and so does
        # a name written as the text of such a link (<a href="https://t.me/x">t.me/x</a>).
        linked = set()
        for href in HREF_ATTR_RE.finditer(content):
            value = html.unescape(href.group(1) or href.group(2) or '').strip()
            if re.match(r'(?:https?:)?//', value, re.I):
                linked.update(n.lower() for n in self.namesInUrl(re.sub(r'^//', 'https://', value))[0])
        text = HREF_ATTR_RE.sub('href=""', content)
        names = [m.group(1) for m in scan(LINK_RE, text) if m.group(1).lower() not in linked]
        names += [m.group(1) for m in scan(SUB_RE, text) if m.group(1).lower() not in linked | {'www'}]
        # tg:// links only ever appear in href attributes.
        names += RESOLVE_RE.findall(content)
        invites = [m.group(1) for m in scan(INVITE_RE, text)]
        return names, invites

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
            if not self.opts['check_usernames']:
                return
            if not eventData or '@' in eventData or ' ' in eventData or eventData.isdigit():
                return
            if eventData.lower() in STOPLIST or eventData.lower() in self.opts.get('_genericusers', '').split(','):
                return
            if len(eventData) < int(self.opts['min_username_length']):
                return
            if not self.validName(eventData):
                self.debug(f"Skipping {eventData}: not a valid Telegram username")
                return
            self.lookup(eventData, event, 'username')
            return

        if eventName == "SOCIAL_MEDIA":
            try:
                network, url = eventData.split(": ", 1)
            except ValueError:
                return
            if network.strip().lower() != "telegram":
                return
            names, invites = self.namesInUrl(url.replace("<SFURL>", "").replace("</SFURL>", ""))
            origin = 'linked'
        elif eventName == "LINKED_URL_EXTERNAL":
            names, invites = self.namesInUrl(eventData)
            origin = 'linked'
        elif eventName == "TARGET_WEB_CONTENT":
            names, invites = self.namesInContent(eventData or '')
            origin = 'content'
        else:
            return

        for name in names:
            if self.validName(name):
                self.lookup(name, event, origin)

        for invite in invites:
            if not invite.isdigit():
                self.lookupInvite(invite, event)

    def fetch(self, url):
        """Fetch a t.me page; None when it failed or was not a Telegram page."""
        if self.disabled:
            return None

        res = self.sf.fetchUrl(url, timeout=self.opts['_fetchtimeout'], useragent=self.opts['_useragent'],
                               headers={'Accept-Language': 'en'})

        if not res or res['code'] is None:
            self.debug(f"No response from Telegram for {url}")
            return None

        if res['code'] == '429':
            self.disabled = True
            self.warnOnce('429', "Telegram rate limited t.me requests; skipping Telegram lookups for the rest of this scan.")
            return None

        # A challenge and a page with no t.me markup (a proxy, captive portal or block page)
        # would come back for every name, so t.me is not asked again this scan. Challenges are
        # never solved or worked around.
        if (res.get('headers') or {}).get('cf-mitigated'):
            self.disabled = True
            self.warnOnce('unexpected', f"Telegram answered {url} with a challenge (HTTP {res['code']}); SpiderFoot does "
                          "not solve challenges, so Telegram lookups stop for the rest of this scan.")
            return None

        # A redirect off https://t.me can only come from Telegram itself (anything in between
        # would fail TLS verification), e.g. to telegram.org: not a page about this name, but
        # no reason to stop the other lookups.
        if not self.fromHost(res.get('realurl') or url, TELEGRAM_HOSTS):
            self.debug(f"Telegram sent {url} to another host or to plain HTTP; skipping it")
            return None

        if res['code'] != '200':
            self.debug(f"Telegram returned HTTP {res['code']} for {url}")
            return None

        if 'tgme_' not in (res['content'] or ''):
            self.disabled = True
            self.warnOnce('unexpected', f"Unexpected page from Telegram for {url} (no t.me markup: a proxy, captive portal "
                          "or block page?); skipping Telegram lookups for the rest of this scan.")
            return None

        return res

    def parsePage(self, page, name):
        """Parse a t.me/{name} page.

        Args:
            page (str): page HTML
            name (str): username that was asked for

        Returns:
            dict: profile, or None when the name is not in use
        """
        title = TITLE_RE.search(page)
        if not title:
            return None

        # The page must be about this name (canonical case comes from the page).
        canonical = None
        app = APPURL_RE.search(page)
        if app and app.group(1).lower() == name.lower():
            canonical = app.group(1)

        extras = [clean(x) for x in EXTRA_RE.findall(page)]
        for extra in extras:
            if extra.lower() == f"@{name.lower()}":
                canonical = canonical or extra[1:]

        if not canonical or not self.validName(canonical):
            self.debug(f"t.me page for {name} is about another name; skipping it")
            return None

        info = {
            'username': canonical,
            'kind': None,
            'title': clean(title.group(1)),
            'verified': 'class="verified-icon"' in page,
            'count': None,
            'has_photo': bool(PHOTO_RE.search(page)),
        }

        counted = None
        for extra in extras:
            m = COUNT_RE.match(extra)
            if m:
                info['count'] = number(m.group(1))
                counted = m.group(2).lower()
                if m.group(3):
                    info['online'] = number(m.group(3))

        kind = KIND_RE.search(page)
        verb = kind.group(1) if kind else None
        if verb == 'Contact':
            info['kind'] = 'user'
        elif verb == 'Launch' or (counted or '').startswith('monthly'):
            info['kind'] = 'bot'
        elif (counted or '').startswith('subscriber') or f'href="/s/{canonical}"' in page:
            info['kind'] = 'channel'
        elif (counted or '').startswith('member'):
            info['kind'] = 'group'
        else:
            info['kind'] = 'chat'

        desc = DESC_RE.search(page)
        links = []
        if desc:
            info['description'] = clean(desc.group(1))[:1000]
            links = [html.unescape(u) for u in HREF_RE.findall(desc.group(1))]
            links += [u.rstrip('.,;:!?)') for u in PLAIN_URL_RE.findall(info['description'])]
        info['links'] = self.dedupeLinks(links, canonical)

        return info

    @staticmethod
    def isTelegramUrl(url):
        """True for any link to a Telegram chat or feature (t.me, telegram.me, telegram.dog, {name}.t.me)."""
        host = (urllib.parse.urlparse(url).hostname or '').lower()
        return host in TELEGRAM_HOSTS or host.endswith('.t.me')

    @staticmethod
    def telegramName(url):
        """The username a t.me link points to, or None for other sites and for links that name no account."""
        host = (urllib.parse.urlparse(url).hostname or '').lower()
        if host.endswith('.t.me') and host not in TELEGRAM_HOSTS:
            m = SUB_RE.match(url)
            return m.group(1) if m else None
        if host not in TELEGRAM_HOSTS:
            return None
        m = LINK_RE.match(url)
        return m.group(1) if m else None

    def dedupeLinks(self, links, name):
        out = []
        for link in links:
            if link in out:
                continue
            target = self.telegramName(link)
            if target and target.lower() == name.lower():
                continue
            out.append(link)
        return out

    def readPreview(self, name):
        """Read a channel's t.me/s/ post preview.

        Args:
            name (str): channel username

        Returns:
            dict: post ids, dates, links and mentions, or None when there is no preview
        """
        posts, dates, links = [], [], []
        before = None

        for _ in range(max(1, int(self.opts['max_preview_pages']))):
            url = f"https://t.me/s/{name}" + (f"?before={before}" if before else "")
            res = self.fetch(url)
            if not res:
                break

            # Non-channels redirect to t.me/{name}.
            if not urllib.parse.urlparse(res['realurl'] or '').path.startswith('/s/'):
                self.debug(f"{name} has no public post preview")
                break

            page = res['content']
            ids = [int(p) for c, p in POST_RE.findall(page) if c.lower() == name.lower()]
            if not ids:
                break

            posts += [i for i in ids if i not in posts]
            dates += [d for _, d in DATE_RE.findall(page)]
            for text in TEXT_RE.findall(page):
                links += [html.unescape(u) for u in HREF_RE.findall(text)]

            if before is not None and min(ids) >= before:
                break
            before = min(ids)

        if not posts:
            return None

        links = self.dedupeLinks(links, name)
        mentions = sorted({t for t in (self.telegramName(u) for u in links) if t and t.lower() not in RESERVED})

        return {
            'post_ids': sorted(posts),
            'first_post': min(dates) if dates else None,
            'last_post': max(dates) if dates else None,
            'links': links,
            'mentions': mentions,
        }

    def lookup(self, name, event, origin):
        """Look up one Telegram username and report what its public pages show.

        Args:
            name (str): username
            event (SpiderFootEvent): event the name came from
            origin (str): 'username' (a USERNAME event), 'content' (page text) or 'linked' (a link to it)
        """
        if self.isRecursive(event):
            self.debug(f"Not looking up Telegram name {name}: found in this module's own output")
            return

        if self.seen(f"name:{name.lower()}"):
            if origin != 'username':
                self.reportWithheld(name.lower(), event, origin)
            return

        res = self.fetch(f"https://t.me/{name}")
        if not res:
            return

        info = self.parsePage(res['content'], name)
        if not info:
            self.debug(f"Telegram name {name} is not in use")
            return

        lookedUp = name
        name = info['username']
        url = f"https://t.me/{name}"

        # t.me decides whether the name is in use and what it is; the Bot API only adds to that.
        if info['kind'] in BOT_API_KINDS:
            chat = self.getChat(name)
            api = self.botApiInfo(chat, name) if chat else None
            if api:
                info['bot_api'] = api
                # Every active username leads to this same chat.
                for alias in api.get('active_usernames', []):
                    self.results[f"name:{alias.lower()}"] = True

        if origin == 'username':
            # The USERNAME as looked up, not the page's spelling of it ("BotFather" for a lookup of
            # "botfather"), so the account merges with what sfp_accounts and sfp_tool_userscanner
            # report (see the convention at the top of sfp_accounts.py).
            parent = SpiderFootEvent("ACCOUNT_EXTERNAL_OWNED", SpiderFootHelpers.accountEventData('telegram', lookedUp),
                                     self.__name__, event)
            self.notifyListeners(parent)
        elif origin == 'content':
            parent = SpiderFootEvent("SOCIAL_MEDIA", f"Telegram: <SFURL>{url}</SFURL>", self.__name__, event)
            self.notifyListeners(parent)
        else:
            parent = event

        # A USERNAME match may be someone else with the same name: their real name and the sites
        # their bio and posts link to would be attributed to the target and searched or followed by
        # other modules (the rule sfp_gamingprofiles applies). The account, its description and the
        # raw data are reported; the rest waits in case a link on the target's pages leads here.
        details = origin != 'username' or self.opts['username_details']

        if info.get('description'):
            text = re.sub(r'\s+', ' ', info['description'])
            self.notifyListeners(SpiderFootEvent(
                "DESCRIPTION_ABSTRACT", f"Telegram {info['kind']} @{name} ({info['title']}): {text}",
                self.__name__, parent))

        links = list(info['links'])

        if info['kind'] == 'channel' and self.opts['fetch_channel_posts']:
            preview = self.readPreview(name)
            if preview:
                info.update({k: preview[k] for k in ('first_post', 'last_post', 'post_ids', 'mentions')})
                info['post_links'] = preview['links'][:int(self.opts['max_post_links'])]
                # Links to Telegram (other chats, invites, gifts, sticker sets) stay in the
                # raw data; other sites are reported so that other modules can pivot on them.
                links += [u for u in info['post_links'] if not self.isTelegramUrl(u)]

        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(info, ensure_ascii=False), self.__name__, parent))

        if details:
            self.reportDetails(info, links, parent)
        else:
            aliases = (info.get('bot_api') or {}).get('active_usernames') or []
            for key in {lookedUp.lower(), name.lower()} | {a.lower() for a in aliases}:
                self.withheld[key] = (info, links)

    def reportDetails(self, info, links, parent):
        """Report an account's display name (HUMAN_NAME) and the sites it links to."""
        if info['kind'] == 'user' and self.opts['emit_human_name'] and looks_like_person(info['title']):
            self.notifyListeners(SpiderFootEvent("HUMAN_NAME", info['title'], self.__name__, parent))

        for link in links:
            if self.seen(f"link:{link}"):
                continue
            self.notifyListeners(SpiderFootEvent("LINKED_URL_EXTERNAL", link, self.__name__, parent))

    def reportWithheld(self, key, event, origin):
        """An account first found by username only is linked from the target's pages too: report its details now."""
        held = self.withheld.get(key)
        if not held:
            return
        info, links = held
        for k in [k for k, v in self.withheld.items() if v is held]:
            del self.withheld[k]

        parent = event
        if origin == 'content':
            parent = SpiderFootEvent("SOCIAL_MEDIA", f"Telegram: <SFURL>https://t.me/{info['username']}</SFURL>",
                                     self.__name__, event)
            self.notifyListeners(parent)
        self.reportDetails(info, links, parent)

    def lookupInvite(self, invite, event):
        """Check a private group invite found on the target."""
        if self.isRecursive(event) or self.seen(f"invite:{invite}"):
            return

        res = self.fetch(f"https://t.me/joinchat/{invite}")
        if not res:
            return

        page = res['content']
        title = TITLE_RE.search(page)
        if not title:
            self.debug(f"Telegram invite {invite} is invalid or expired")
            return

        info = {'invite': invite, 'kind': 'invite', 'title': clean(title.group(1))}
        for extra in (clean(x) for x in EXTRA_RE.findall(page)):
            m = COUNT_RE.match(extra)
            if m:
                info['count'] = number(m.group(1))
        desc = DESC_RE.search(page)
        if desc:
            info['description'] = clean(desc.group(1))[:1000]

        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(info, ensure_ascii=False), self.__name__, event))

# End of sfp_telegram class
