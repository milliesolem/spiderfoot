# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_social
# Purpose:      Identify the usage of popular social networks
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     26/05/2013
# Copyright:   (c) Steve Micallef 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
from urllib.parse import unquote

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

# Subdomains that serve the same profiles as the bare host. Other subdomains
# are help centres, blogs and developer docs (help.x.com/en, docs.github.com/en,
# developers.facebook.com/docs, about.gitlab.com/pricing) whose first path
# segment is not an account.
PROFILE_SUBDOMAINS = r'(?:www|m|mobile)'


def _site(host: str, subdomains: str = PROFILE_SUBDOMAINS) -> str:
    """Anchor a pattern to a host, optionally behind one of the profile subdomains."""
    return r'^https?://(?:' + subdomains + r'\.)?' + host + '/'


# Telegram usernames: 5-32 letters, digits and underscores, starting with a
# letter and not ending with an underscore; collectible names bought on
# Fragment can be 4 characters long (sfp_telegram accepts the same).
TELEGRAM_NAME = r'[a-z][a-z0-9_]{2,30}[a-z0-9]'
# t.me, telegram.me and telegram.dog serve the same pages.
TELEGRAM_HOST = r'(?:t\.me|telegram\.me|telegram\.dog)'

# Links are matched with the query string and fragment removed. A pattern
# with a named group "user" also yields that group as a USERNAME; a group
# named "name" is an account name that is checked against the reserved
# paths but not reported as a USERNAME (a channel preview or a post);
# patterns with neither (invite links, numeric IDs) only report the presence.
#
# Network names are part of the SOCIAL_MEDIA event data, and other modules
# select their events by them: sfp_github, sfp_twitter and sfp_myspace
# ("Github", "Twitter", "MySpace"), sfp_telegram, sfp_discord and sfp_youtube
# ("Telegram", "Discord", "YouTube") and sfp_gamingprofiles ("Steam",
# "Twitch", "Kick", "Roblox", "Minecraft"). Keep those names as they are.
# The Telegram, Discord, YouTube and gaming patterns cover every link form
# those modules resolve, because they leave the SOCIAL_MEDIA event for a
# link to this module and only report the ones they find in page text.
regexps = dict({
    # Country subdomains such as tr.linkedin.com/in/... serve the same profiles
    "LinkedIn (Individual)": [_site(r'linkedin\.com', r'(?:www|m|[a-z]{2})') + r'in/(?P<user>[\w\-%]{3,100})/?$'],
    "LinkedIn (Company)": [_site(r'linkedin\.com', r'(?:www|m|[a-z]{2})') + r'company/(?P<user>[\w\-%.]{2,100})/?$'],
    "Github": [_site(r'github\.com', r'(?:www|gist)') + r'(?P<user>[a-z0-9](?:[a-z0-9\-]{0,38}))(?:/.*)?$'],
    "Bitbucket": [_site(r'bitbucket\.org') + r'(?P<user>[\w\-]+)(?:/.*)?$'],
    "Gitlab": [_site(r'gitlab\.com') + r'(?P<user>[\w\-.]+)(?:/.*)?$'],
    # Locale subdomains such as tr-tr.facebook.com serve the same pages
    "Facebook": [_site(r'(?:facebook|fb)\.com', r'(?:www|m|mobile|web|[a-z]{2}-[a-z]{2})') + r'(?P<user>[\w\-.]{3,80})/?$'],
    "MySpace": [_site(r'myspace\.com') + r'(?P<user>[\w.]+)/?$'],
    # music.youtube.com serves the same channels (sfp_youtube resolves them),
    # but its other first path segments are app pages.
    "YouTube": [
        _site(r'youtube\.com', r'(?:www|m|mobile|music)') + r'@(?P<user>[\w\-][\w\-.]{1,28}[\w\-])(?:/.*)?$',
        _site(r'youtube\.com', r'(?:www|m|mobile|music)') + r'(?:c|user)/(?P<user>[\w\-.]+)(?:/.*)?$',
        _site(r'youtube\.com', r'(?:www|m|mobile|music)') + r'channel/UC[\w\-]{22}(?:/.*)?$',
        _site(r'youtube\.com') + r'(?P<user>\w+)/?$',
    ],
    "Twitter": [_site(r'(?:twitter|x)\.com') + r'(?P<user>\w{1,15})/?$'],
    "SlideShare": [_site(r'slideshare\.net') + r'(?P<user>\w+)/?$'],
    "Instagram": [_site(r'instagram\.com') + r'(?P<user>[\w.]+)/?$'],
    "TikTok": [_site(r'tiktok\.com') + r'@(?P<user>[\w.]{2,24})/?$'],
    "Telegram": [
        # A chat: a user, bot, group or channel (bots are not USERNAMEs, see not_usernames).
        _site(TELEGRAM_HOST, r'www') + r'(?P<user>' + TELEGRAM_NAME + r')/?$',
        # {name}.t.me redirects to t.me/{name}.
        r'^https?://(?P<user>' + TELEGRAM_NAME + r')\.t\.me/?$',
        # A channel's public post preview, or a post in a channel or group (in a forum
        # group, t.me/{group}/{topic}/{post}).
        _site(TELEGRAM_HOST, r'www') + r's/(?P<name>' + TELEGRAM_NAME + r')(?:/\d+)?/?$',
        _site(TELEGRAM_HOST, r'www') + r'(?P<name>' + TELEGRAM_NAME + r')/\d+(?:/\d+)?/?$',
        # Private group invites, and t.me/+<phone number> contact links.
        _site(TELEGRAM_HOST, r'www') + r'(?:\+|joinchat/)[\w\-]+/?$',
    ],
    # The invite and profile link forms sfp_discord resolves.
    "Discord": [
        _site(r'discord\.gg', r'(?:www|ptb|canary)') + r'(?:invite/)?[a-z0-9\-]{2,32}/?$',
        _site(r'discord(?:app)?\.com', r'(?:www|ptb|canary)') + r'invite/[a-z0-9\-]{2,32}/?$',
        _site(r'discord(?:app)?\.com', r'(?:www|ptb|canary)') + r'users/\d{17,20}/?$',
    ],
    # Gaming profiles also match with a sub-page of the profile (twitch.tv/{name}/videos,
    # steamcommunity.com/id/{name}/games), as sfp_gamingprofiles' parse_link() resolves them.
    "Twitch": [_site(r'twitch\.tv') + r'(?P<user>\w{3,25})(?:/.*)?$'],
    "Kick": [_site(r'kick\.com') + r'(?P<user>[\w\-]{3,25})(?:/.*)?$'],
    "Steam": [
        _site(r'steamcommunity\.com') + r'id/(?P<user>[\w\-]{2,32})(?:/.*)?$',
        _site(r'steamcommunity\.com') + r'(?:profiles/\d{17}|groups/[\w\-]+)(?:/.*)?$',
    ],
    # Profiles are addressed by numeric id (optionally behind a locale such as /tr/).
    "Roblox": [_site(r'roblox\.com', r'(?:www|m|web)') + r'(?:[a-z]{2}(?:-[a-z]{2})?/)?users/\d{1,12}(?:/profile(?:/.*)?)?/?$'],
    # NameMC profiles of Minecraft accounts, by name (a ".N" suffix picks one of
    # the accounts that have held the name) or by UUID.
    "Minecraft": [
        _site(r'namemc\.com') + r'profile/(?P<user>[a-z0-9_]{3,16})(?:\.\d+)?(?:/.*)?$',
        _site(r'namemc\.com') + r'profile/(?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\.\d+)?(?:/.*)?$',
    ],
    "Reddit": [
        _site(r'reddit\.com', r'(?:www|m|old|new|np)') + r'(?:u|user)/(?P<user>[\w\-]{3,20})/?$',
        _site(r'reddit\.com', r'(?:www|m|old|new|np)') + r'r/\w+/?$',
    ],
    "Threads": [_site(r'threads\.(?:net|com)') + r'@(?P<user>[\w.]{1,30})/?$'],
    "Bluesky": [_site(r'bsky\.app') + r'profile/[\w\-.:]+/?$'],
    "VK": [
        # Numeric IDs (vk.com/id1, /club123, /public123) are not usernames
        _site(r'vk\.com') + r'(?:id|club|public)\d+/?$',
        _site(r'vk\.com') + r'(?P<user>[a-z][\w.]{1,31})/?$',
    ],
    # Ekşi Sözlük has also been served from numbered mirror domains while
    # blocked in Turkey (eksisozluk1923.com and others).
    "Ekşi Sözlük": [_site(r'eksisozluk\d*\.com') + r'biri/[^/]+/?$'],
})

# First path segments that are site features rather than accounts.
reserved = dict({
    "Github": {
        'about', 'account', 'apps', 'blog', 'codespaces', 'collections', 'contact', 'copilot',
        'customer-stories', 'dashboard', 'discussions', 'education', 'enterprise', 'events',
        'explore', 'features', 'git-guides', 'issues', 'join', 'login', 'logout', 'marketplace',
        'mobile', 'new', 'notifications', 'open-source', 'organizations', 'orgs', 'partners',
        'password_reset', 'premium-support', 'pricing', 'pulls', 'readme', 'resources', 'search',
        'security', 'sessions', 'settings', 'signup', 'site', 'solutions', 'sponsors', 'stars',
        'team', 'topics', 'trending', 'users', 'watching',
    },
    "Bitbucket": {'account', 'blog', 'dashboard', 'product', 'repo', 'site', 'socialauth'},
    "Gitlab": {'-', 'admin', 'api', 'dashboard', 'explore', 'groups', 'help', 'profile', 'projects', 'search', 'users'},
    "Facebook": {
        'ads', 'business', 'dialog', 'events', 'gaming', 'groups', 'hashtag', 'help', 'home',
        'legal', 'login', 'marketplace', 'media', 'pages', 'people', 'plugins', 'policies',
        'privacy', 'settings', 'share', 'sharer', 'tr', 'watch',
    },
    "YouTube": {
        'about', 'account', 'ads', 'attribution_link', 'c', 'channel', 'creators', 'embed', 'explore', 'feed',
        'gaming', 'hashtag', 'howyoutubeworks', 'kids', 'live', 'logout', 'music', 'new', 'playlist', 'podcasts',
        'premium', 'redirect', 'results', 's', 'shorts', 'signin', 't', 'trending', 'upload', 'user', 'watch',
    },
    "Twitter": {
        'about', 'compose', 'download', 'explore', 'hashtag', 'home', 'i', 'intent', 'jobs', 'login',
        'messages', 'notifications', 'privacy', 'search', 'settings', 'share', 'signup', 'tos',
    },
    "Instagram": {'about', 'accounts', 'developer', 'direct', 'explore', 'legal', 'p', 'reel', 'reels', 'stories', 'tv'},
    # Telegram's feature links (https://core.telegram.org/api/links); the same set as sfp_telegram's.
    # Names shorter than four characters (s, c, iv, bg, nft) never match TELEGRAM_NAME anyway.
    "Telegram": {
        'addemoji', 'addlist', 'addstickers', 'addtheme', 'bg', 'boost', 'c', 'confirmphone', 'contact',
        'giftcode', 'invoice', 'iv', 'joinchat', 'login', 'm', 'nft', 'premium', 'proxy', 's', 'setlanguage',
        'share', 'socks',
    },
    # The same sets as sfp_gamingprofiles' RESERVED (its 'p' is too short to match here).
    "Twitch": {
        'directory', 'downloads', 'drops', 'friends', 'inventory', 'jobs', 'login', 'messages', 'moderator',
        'payments', 'popout', 'prime', 'search', 'settings', 'signup', 'store', 'subs', 'subscriptions', 'team',
        'turbo', 'videos', 'wallet',
    },
    "Kick": {
        'about', 'api', 'browse', 'categories', 'category', 'community-guidelines', 'dashboard', 'dmca-policy',
        'following', 'login', 'popout', 'privacy-policy', 'search', 'signup', 'terms-of-service', 'video',
    },
    "SlideShare": {'about', 'business', 'explore', 'featured', 'login', 'privacy', 'search', 'signup', 'terms', 'upload'},
    "VK": {'about', 'apps', 'dev', 'feed', 'friends', 'groups', 'im', 'login', 'music', 'search', 'support', 'terms', 'video'},
})

# Account names that are reported as present but not as a USERNAME. Telegram
# bot usernames must end in "bot": a bot is a service, not a person, and its
# name would only send sfp_accounts and the like searching other sites.
not_usernames = dict({
    "Telegram": re.compile(r'bot$', re.IGNORECASE),
})


class sfp_social(SpiderFootPlugin):

    meta = {
        'name': "Social Network Identifier",
        'summary': "Identify presence on social media networks such as LinkedIn, X (Twitter), YouTube, Discord, Telegram and others.",
        'flags': [],
        'useCases': ["Footprint", "Passive"],
        'categories': ["Social Media"]
    }

    opts = {}

    optdescs = {
    }

    results = None
    usernames = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.usernames = self.tempStorage()
        self.__dataSource__ = "Target Website"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["LINKED_URL_EXTERNAL"]

    def producedEvents(self):
        return ["SOCIAL_MEDIA", "USERNAME"]

    @staticmethod
    def identify(url: str):
        """Work out which social network a link points to.

        Args:
            url (str): link

        Returns:
            tuple: (network, username or None), or None when not a profile link
        """
        # Old Twitter links carried the account in a "#!/" fragment.
        link = url.strip().replace('/#!/', '/')
        link = re.split(r'[?#]', link, maxsplit=1)[0]

        for network, patterns in regexps.items():
            for regex in patterns:
                bits = re.match(regex, link, re.IGNORECASE)
                if not bits:
                    continue

                groups = bits.groupdict()
                username = groups.get('user')
                name = username or groups.get('name')
                if name:
                    # LinkedIn slugs with non-ASCII letters arrive percent-encoded
                    name = unquote(name)
                    if name.lower() in reserved.get(network, ()):
                        return None
                    if name.lower().endswith('.php'):
                        return None

                if username:
                    username = unquote(username)
                    rule = not_usernames.get(network)
                    if rule and rule.search(username):
                        username = None

                return network, username

        return None

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            return

        self.results[eventData] = True

        found = self.identify(eventData)
        if not found:
            return

        network, username = found

        self.info(f"Matched {network} in {eventData}")
        evt = SpiderFootEvent(
            "SOCIAL_MEDIA", f"{network}: <SFURL>{eventData}</SFURL>",
            self.__name__,
            event
        )
        self.notifyListeners(evt)

        if not username:
            return

        if username.lower() in self.usernames:
            return

        self.usernames[username.lower()] = True
        evt = SpiderFootEvent("USERNAME", username, self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_social class
