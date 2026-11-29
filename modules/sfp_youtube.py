# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_youtube
# Purpose:      Resolve YouTube channels from links and usernames via the public
#               channel feeds, oEmbed and (optionally) the YouTube Data API v3.
#
# Created:     2026-11-29
# Licence:     MIT
# -------------------------------------------------------------------------------

import html
import json
import re
import urllib.parse
import xml.etree.ElementTree as ET

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin

# The host must not be the tail of another name (notyoutube.com, evil-youtube.com).
SITE = r'(?<![A-Za-z0-9.-])(?:https?://)?(?:(?:www|m|music)\.)?'
HOST = SITE + r'youtube\.com/'
CHANNEL_RE = re.compile(HOST + r'channel/(UC[A-Za-z0-9_-]{22})(?![A-Za-z0-9_-])', re.I)
HANDLE_RE = re.compile(HOST + r'@([A-Za-z0-9_-][A-Za-z0-9._-]{1,28}[A-Za-z0-9_-])(?![A-Za-z0-9_-])', re.I)
# /c/ and /user/ names; a full stop that ends a sentence is not part of the name.
LEGACY_RE = re.compile(
    HOST + r'(c|user)/([A-Za-z0-9_-](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9_-])?)(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])', re.I)
VIDEO_RE = re.compile(
    SITE + r'(?:youtube(?:-nocookie)?\.com/(?:watch\?(?:[^"\s<>]*&(?:amp;)?)?v=|shorts/|embed/|live/)|youtu\.be/)'
    r'([A-Za-z0-9_-]{11})(?![A-Za-z0-9_-])',
    re.I)

YOUTUBE_HOSTS = {'youtube.com', 'www.youtube.com', 'm.youtube.com', 'music.youtube.com', 'youtu.be',
                 'www.youtube-nocookie.com', 'youtube-nocookie.com'}

# Handles are 3-30 characters of letters, digits, _ - and .
HANDLE_OK_RE = re.compile(r'^[A-Za-z0-9_-][A-Za-z0-9._-]{1,28}[A-Za-z0-9_-]$')

STOPLIST = {'admin', 'root', 'test', 'user', 'info', 'support', 'contact', 'webmaster', 'null', 'none'}

HREF_ATTR_RE = re.compile(r'''\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')''', re.I)

NS = {
    'a': 'http://www.w3.org/2005/Atom',
    'yt': 'http://www.youtube.com/xml/schemas/2015',
    'media': 'http://search.yahoo.com/mrss/',
}

API = "https://www.googleapis.com/youtube/v3/channels"

# ACCOUNT_EXTERNAL_OWNED for a USERNAME match follows the convention documented at the
# top of sfp_accounts.py: SpiderFootHelpers.accountEventData() builds it from the
# 'youtube' (@handle) or 'youtube-user' (legacy /user/ name) entry of
# spiderfoot/dicts/account-sites.json, with the USERNAME as looked up, so a channel
# sfp_accounts or sfp_tool_userscanner also finds is reported with the same data.


def scan(regex, text):
    """Yield regex matches that are not a path segment of some other host."""
    for m in regex.finditer(text):
        start = m.start()
        if start and text[start - 1] == '/' and text[max(0, start - 2):start] != '//':
            continue
        yield m


class sfp_youtube(SpiderFootPlugin):

    meta = {
        'name': "YouTube",
        'summary': "Resolve YouTube channels from links and usernames via public feeds and the YouTube Data API.",
        'flags': ["apikey-optional"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Social Media"],
        'dataSource': {
            'website': "https://www.youtube.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://developers.google.com/youtube/data/reference/rest/v3/channels/list",
                "https://cloud.google.com/docs/authentication/api-keys-use",
                "https://oembed.com/",
            ],
            'apiKeyInstructions': [
                "Visit https://console.cloud.google.com/",
                "Create or select a project",
                "APIs & Services > Library: enable YouTube Data API v3",
                "APIs & Services > Credentials > Create credentials > API key",
                "Restrict the key to YouTube Data API v3 (default quota 10,000 units/day; channels.list costs 1 unit)",
            ],
            'favIcon': "https://www.youtube.com/favicon.ico",
            'logo': "https://www.youtube.com/img/desktop/yt_1200.png",
            'description': "YouTube is Google's video sharing platform. "
            "Without an API key, the module resolves channel ids and legacy usernames through the public "
            "channel RSS feed (title and latest uploads) and the uploader of linked videos through oEmbed. "
            "With a YouTube Data API v3 key it also resolves @handles and checks usernames, and reports the "
            "channel description, country, creation date and subscriber, view and video counts.",
        }
    }

    opts = {
        'api_key': '',
        'check_usernames': True,
        'max_videos': 5,
        'resolve_video_links': True,
        'max_video_links': 25,
        'min_username_length': 4,
        'username_details': False,
    }

    optdescs = {
        'api_key': "YouTube Data API v3 key. Without it, only channel IDs and legacy /user/ names are resolved, via the public RSS feed.",
        'check_usernames': "Check whether a USERNAME is a YouTube channel: by @handle with an API key, otherwise only as a legacy /user/ name via the RSS feed.",
        'max_videos': "Max latest uploads of a channel to include in its raw data.",
        'resolve_video_links': "Look up the uploader of linked and embedded videos via oEmbed (raw data only; a linked video does not show ownership).",
        'max_video_links': "Max videos to look up per scan.",
        'min_username_length': "Skip usernames shorter than this.",
        'username_details': "Also report the real name, location and linked sites of accounts found only because their name equals a USERNAME. "
        "Such matches are often other people who share the name, and other modules search and follow what is reported. "
        "Accounts linked from the target's pages always get these details.",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.keylessDisabled = False
        self.apiDisabled = False
        self.videosResolved = 0
        self.warned = set()
        # Details held back from channels found only by username, by channel id, until the
        # same channel turns up linked from the target's pages.
        self.withheld = dict()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["SOCIAL_MEDIA", "LINKED_URL_EXTERNAL", "TARGET_WEB_CONTENT", "USERNAME"]

    def producedEvents(self):
        return ["ACCOUNT_EXTERNAL_OWNED", "SOCIAL_MEDIA", "DESCRIPTION_ABSTRACT", "COUNTRY_NAME", "RAW_RIR_DATA"]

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

    def warnOnce(self, key, msg, error=True):
        if key in self.warned:
            return
        self.warned.add(key)
        if error:
            self.error(msg)
        else:
            self.info(msg)

    # ---------------------------------------------------------------- parsing

    @staticmethod
    def refsInUrl(url):
        """What a single YouTube link points to.

        Returns:
            list: (kind, value) tuples; kind is channel, handle, c, user or video
        """
        url = url.strip()
        host = (urllib.parse.urlparse(url if '://' in url else 'https://' + url).hostname or '').lower()
        if host not in YOUTUBE_HOSTS:
            return []

        for regex, kind in ((CHANNEL_RE, 'channel'), (HANDLE_RE, 'handle')):
            m = regex.match(url)
            if m:
                return [(kind, m.group(1))]

        m = LEGACY_RE.match(url)
        if m:
            return [(m.group(1).lower(), m.group(2))]

        m = VIDEO_RE.search(url)
        if m:
            return [('video', m.group(1))]

        return []

    @staticmethod
    def refsInContent(content):
        # Links in href attributes reach the module as LINKED_URL_EXTERNAL, and so does a
        # channel written as the text of such a link; embedded players (iframe src) do not,
        # so they are kept.
        linked = set()
        for href in HREF_ATTR_RE.finditer(content):
            value = html.unescape(href.group(1) or href.group(2) or '').strip()
            if re.match(r'(?:https?:)?//', value, re.I):
                linked.update((k, v.lower()) for k, v in sfp_youtube.refsInUrl(re.sub(r'^//', 'https://', value)))
        text = HREF_ATTR_RE.sub('href=""', content)
        refs = [('channel', m.group(1)) for m in scan(CHANNEL_RE, text)]
        refs += [('handle', m.group(1)) for m in scan(HANDLE_RE, text)]
        refs += [(m.group(1).lower(), m.group(2)) for m in scan(LEGACY_RE, text)]
        refs += [('video', m.group(1)) for m in scan(VIDEO_RE, text)]
        return [(k, v) for k, v in refs if (k, v.lower()) not in linked]

    # ---------------------------------------------------------------- sources

    def fetchYouTube(self, url):
        """GET a www.youtube.com URL; None when it failed or hit the consent wall."""
        if self.keylessDisabled:
            return None

        res = self.sf.fetchUrl(url, timeout=self.opts['_fetchtimeout'], useragent=self.opts['_useragent'],
                               headers={'Accept-Language': 'en'})

        if not res or res['code'] is None:
            self.debug(f"No response from YouTube for {url}")
            return None

        if (urllib.parse.urlparse(res.get('realurl') or '').hostname or '').lower() == 'consent.youtube.com':
            # Requests from the EU are redirected to a cookie consent form; it is never answered.
            self.keylessDisabled = True
            self.warnOnce('consent', "YouTube redirected to its cookie consent page (consent.youtube.com); "
                          "skipping keyless YouTube lookups for the rest of this scan.", error=False)
            return None

        if res['code'] == '429':
            self.keylessDisabled = True
            self.warnOnce('429', "YouTube rate limited requests; skipping keyless YouTube lookups for the rest of this scan.")
            return None

        return res

    def readFeed(self, param, value):
        """Read a channel's public RSS feed.

        Args:
            param (str): channel_id or user
            value (str): channel id or legacy username

        Returns:
            dict: channel_id, title, url and latest_videos, or None
        """
        res = self.fetchYouTube(f"https://www.youtube.com/feeds/videos.xml?{param}={urllib.parse.quote(value)}")
        if not res:
            return None

        if res['code'] == '404':
            self.debug(f"No YouTube channel for {param}={value}")
            return None

        if res['code'] != '200':
            self.debug(f"YouTube feed returned HTTP {res['code']} for {param}={value}")
            return None

        try:
            root = ET.fromstring((res['content'] or '').encode('utf-8'))
        except ET.ParseError:
            self.warnOnce('feed-xml', f"Unexpected non-XML reply from the YouTube feed for {param}={value}")
            return None

        if root.tag != f"{{{NS['a']}}}feed":
            self.warnOnce('feed-xml', f"Unexpected reply from the YouTube feed for {param}={value}")
            return None

        # The feed-level yt:channelId has lost its UC prefix, so the id is taken
        # from the channel link (or the entries, which still carry it).
        channelId = None
        alt = root.find("a:link[@rel='alternate']", NS)
        if alt is not None:
            m = CHANNEL_RE.match(alt.get('href') or '')
            if m:
                channelId = m.group(1)
        if not channelId:
            for cid in root.findall('a:entry/yt:channelId', NS):
                if (cid.text or '').startswith('UC'):
                    channelId = cid.text
                    break
        if not channelId:
            self.debug(f"YouTube feed for {param}={value} names no channel")
            return None

        if param == 'channel_id' and channelId != value:
            self.debug(f"YouTube feed for {value} is about {channelId}; skipping it")
            return None

        videos = []
        for entry in root.findall('a:entry', NS)[:max(0, int(self.opts['max_videos']))]:
            video = {
                'id': entry.findtext('yt:videoId', namespaces=NS),
                'title': entry.findtext('a:title', namespaces=NS),
                'published': entry.findtext('a:published', namespaces=NS),
            }
            stats = entry.find('media:group/media:community/media:statistics', NS)
            if stats is not None and (stats.get('views') or '').isdigit():
                video['views'] = int(stats.get('views'))
            videos.append(video)

        return {
            'channel_id': channelId,
            'title': root.findtext('a:title', namespaces=NS),
            'url': f"https://www.youtube.com/channel/{channelId}",
            'latest_videos': videos,
        }

    def queryApi(self, param, value):
        """Look a channel up with channels.list.

        Args:
            param (str): id, forHandle or forUsername
            value (str): value

        Returns:
            dict: the first channel resource, or None
        """
        if not self.opts['api_key'] or self.apiDisabled:
            return None

        qs = urllib.parse.urlencode({'part': 'snippet,statistics,brandingSettings', param: value})
        # The key goes in the X-Goog-Api-Key header (as Google documents for REST
        # calls) so that it never appears in URLs or logs.
        res = self.sf.fetchUrl(f"{API}?{qs}", timeout=self.opts['_fetchtimeout'], useragent=self.opts['_useragent'],
                               headers={'X-Goog-Api-Key': self.opts['api_key'], 'Accept': 'application/json'})

        if not res or res['code'] is None:
            self.debug(f"No response from the YouTube Data API for {param}={value}")
            return None

        try:
            data = json.loads(res['content'] or '')
        except (TypeError, ValueError):
            data = None

        if res['code'] != '200':
            err = data.get('error') if isinstance(data, dict) and isinstance(data.get('error'), dict) else {}
            entries = [d for key in ('details', 'errors') if isinstance(err.get(key), list) for d in err[key]]
            reasons = [d.get('reason') for d in entries if isinstance(d, dict)]
            if res['code'] in ('401', '403', '429') or 'API_KEY_INVALID' in reasons:
                # Bad, missing or exhausted key: the keyless lookups carry on.
                self.apiDisabled = True
                self.warnOnce('api', f"YouTube Data API error {res['code']} {err.get('status') or ''} "
                              f"({', '.join(r for r in reasons if r) or err.get('message')}); "
                              "not using the API for the rest of this scan.")
            else:
                self.debug(f"YouTube Data API returned HTTP {res['code']} for {param}={value}")
            return None

        if not isinstance(data, dict):
            self.warnOnce('api-json', "Unexpected non-JSON reply from the YouTube Data API")
            return None

        items = data.get('items')
        if not isinstance(items, list) or not items or not isinstance(items[0], dict):
            self.debug(f"No YouTube channel for {param}={value}")
            return None

        return items[0]

    # ---------------------------------------------------------------- events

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
            if network.strip().lower() != "youtube":
                return
            refs = self.refsInUrl(url.replace("<SFURL>", "").replace("</SFURL>", ""))
            fromContent = False
        elif eventName == "LINKED_URL_EXTERNAL":
            refs = self.refsInUrl(eventData)
            fromContent = False
        elif eventName == "TARGET_WEB_CONTENT":
            refs = self.refsInContent(eventData or '')
            fromContent = True
        else:
            return

        for kind, value in refs:
            if kind == 'video':
                self.resolveVideo(value, event)
            else:
                self.resolveChannel(kind, value, event, fromContent)

    def resolveChannel(self, kind, value, event, fromContent):
        """Resolve a channel link and report it.

        Args:
            kind (str): channel, handle, c or user
            value (str): channel id, handle or name
            event (SpiderFootEvent): event the link was found in
            fromContent (bool): found in page text (no SOCIAL_MEDIA event exists for it yet)
        """
        if self.isRecursive(event):
            return

        if kind == 'channel' and f"channel:{value}" in self.results:
            self.reportWithheld(value, event, fromContent)
            return

        # /c/{name} and /@{name} are looked up the same way (forHandle).
        refKind = 'handle' if kind == 'c' else kind
        if self.seen(f"ref:{refKind}:{value if kind == 'channel' else value.lower()}"):
            return

        feed = None
        channel = None
        if kind == 'channel':
            feed = self.readFeed('channel_id', value)
            channel = self.queryApi('id', value)
        elif kind == 'user':
            feed = self.readFeed('user', value)
            channel = self.queryApi('forUsername', value)
        else:
            # @handles (and /c/ names, which now map to handles) are resolvable only with the API.
            if not self.opts['api_key']:
                self.debug(f"Not resolving YouTube {kind} {value}: needs api_key")
                return
            channel = self.queryApi('forHandle', '@' + value)

        info = self.channelInfo(feed, channel)
        if not info:
            return

        if self.seen(f"channel:{info['channel_id']}"):
            self.reportWithheld(info['channel_id'], event, fromContent)
            return

        parent = event
        if fromContent:
            parent = SpiderFootEvent("SOCIAL_MEDIA", f"YouTube: <SFURL>{info['url']}</SFURL>", self.__name__, event)
            self.notifyListeners(parent)

        self.report(info, channel, parent)

    def reportWithheld(self, channelId, event, fromContent):
        """A channel first found by username only is linked from the target's pages too: report its details now."""
        info = self.withheld.pop(channelId, None)
        if not info:
            return
        parent = event
        if fromContent:
            parent = SpiderFootEvent("SOCIAL_MEDIA", f"YouTube: <SFURL>{info['url']}</SFURL>", self.__name__, event)
            self.notifyListeners(parent)
        self.reportDetails(info, parent)

    def checkUsername(self, username, event):
        if not self.opts['check_usernames']:
            return

        if not username or '@' in username or ' ' in username or username.isdigit():
            return

        if username.lower() in STOPLIST or username.lower() in self.opts.get('_genericusers', '').split(','):
            return

        if len(username) < int(self.opts['min_username_length']) or not HANDLE_OK_RE.match(username):
            return

        if self.isRecursive(event) or self.seen(f"username:{username.lower()}"):
            return

        if self.opts['api_key'] and not self.apiDisabled:
            channel = self.queryApi('forHandle', '@' + username)
            if not channel:
                return
            custom = ((channel.get('snippet') or {}).get('customUrl') or '').lower()
            if custom and custom != '@' + username.lower():
                self.debug(f"YouTube handle lookup for {username} returned {custom}; skipping it")
                return
            key = 'youtube'
            feed = None
        else:
            # Without a key only pre-2014 legacy usernames can be checked.
            if not re.match(r'^[A-Za-z0-9]{3,60}$', username):
                return
            feed = self.readFeed('user', username)
            if not feed:
                return
            channel = None
            key = 'youtube-user'

        info = self.channelInfo(feed, channel)
        if not info:
            return

        account = SpiderFootEvent("ACCOUNT_EXTERNAL_OWNED", SpiderFootHelpers.accountEventData(key, username),
                                  self.__name__, event)
        self.notifyListeners(account)

        if not self.seen(f"channel:{info['channel_id']}"):
            # A channel named like a USERNAME may be a namesake's: its country would be attributed to
            # the target (sfp_gamingprofiles' rule). It waits in case a link on the target's pages leads here.
            details = self.opts['username_details']
            self.report(info, channel, account, details)
            if not details:
                self.withheld[info['channel_id']] = info

    def resolveVideo(self, videoId, event):
        """Put the uploader of a linked or embedded video in the raw data (no account: it shows no ownership)."""
        if not self.opts['resolve_video_links']:
            return

        if self.isRecursive(event) or self.seen(f"video:{videoId}"):
            return

        if self.videosResolved >= int(self.opts['max_video_links']):
            return
        self.videosResolved += 1

        watch = f"https://www.youtube.com/watch?v={videoId}"
        res = self.fetchYouTube(f"https://www.youtube.com/oembed?url={watch}&format=json")
        if not res:
            return

        if res['code'] != '200':
            self.debug(f"No oEmbed data for YouTube video {videoId}: HTTP {res['code']}")
            return

        try:
            data = json.loads(res['content'] or '')
        except (TypeError, ValueError):
            data = None
        if not isinstance(data, dict):
            self.warnOnce('oembed-json', f"Unexpected non-JSON oEmbed reply for YouTube video {videoId}")
            return

        raw = {
            'video_id': videoId,
            'url': watch,
            'title': data.get('title'),
            'author_name': data.get('author_name'),
            'author_url': data.get('author_url'),
        }
        m = HANDLE_RE.match(data.get('author_url') or '')
        if m:
            raw['author_handle'] = '@' + m.group(1)

        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(raw, ensure_ascii=False), self.__name__, event))

    # ---------------------------------------------------------------- output

    @staticmethod
    def channelInfo(feed, channel):
        """Merge what the feed and the API returned about one channel."""
        if not feed and not channel:
            return None

        info = dict(feed or {})
        if channel:
            snippet = channel.get('snippet') or {}
            stats = channel.get('statistics') or {}
            branding = (channel.get('brandingSettings') or {}).get('channel') or {}
            if not channel.get('id'):
                return info or None
            info['channel_id'] = channel['id']
            info['url'] = f"https://www.youtube.com/channel/{channel['id']}"
            info['title'] = snippet.get('title') or info.get('title')
            for field, value in (
                ('custom_url', snippet.get('customUrl')),
                ('published_at', snippet.get('publishedAt')),
                ('country', snippet.get('country')),
                ('subscribers', 'hidden' if stats.get('hiddenSubscriberCount') else stats.get('subscriberCount')),
                ('videos', stats.get('videoCount')),
                ('views', stats.get('viewCount')),
                ('keywords', branding.get('keywords')),
            ):
                if value not in (None, ''):
                    info[field] = value
            if snippet.get('description'):
                info['description'] = snippet['description']

        return info if info.get('channel_id') else None

    def report(self, info, channel, parent, details=True):
        """Report a channel: its description, raw data and (with details) its country."""
        description = (info.get('description') or '').strip()
        if description:
            text = re.sub(r'\s+', ' ', description)[:1000]
            self.notifyListeners(SpiderFootEvent(
                "DESCRIPTION_ABSTRACT", f"YouTube channel {info.get('title')}: {text}", self.__name__, parent))

        if details:
            self.reportDetails(info, parent)

        raw = {k: v for k, v in info.items() if k != 'description'}
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(raw, ensure_ascii=False), self.__name__, parent))

    def reportDetails(self, info, parent):
        country = SpiderFootHelpers.countryNameFromCountryCode(info.get('country')) if info.get('country') else None
        if country:
            self.notifyListeners(SpiderFootEvent("COUNTRY_NAME", country, self.__name__, parent))

# End of sfp_youtube class
