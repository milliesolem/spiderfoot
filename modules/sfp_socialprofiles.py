# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_socialprofiles
# Purpose:      Tries to discover social media profiles of any identified human names.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     12/04/2014
# Copyright:   (c) Steve Micallef 2014
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin
from spiderfoot import search as providers
from spiderfoot.search import GoogleSearch

# Site name (as emitted) -> the domain searched with site:, a pattern for
# profile URLs in the results (group "profile" is what gets reported,
# group "handle" is the first path segment), first path segments that are
# site pages rather than profiles, and whether the profile page can be
# fetched to confirm it. LinkedIn answers HTTP 999 and Instagram redirects
# to its login page, so for those only the search result's title and
# snippet can confirm a profile.
sites = {
    "Facebook": {
        "domain": "facebook.com",
        "profile": re.compile(
            r'^(?P<profile>https?://(?:[a-z0-9-]+\.)?facebook\.com/'
            r'(?:profile\.php\?id=\d+|people/[^/?#]+/\d+|(?P<handle>[A-Za-z0-9.\-]+)))/?(?:[?#&].*)?$',
            re.IGNORECASE),
        "reserved": {
            "about", "ads", "business", "events", "gaming", "groups", "hashtag", "help", "home.php", "login",
            "login.php", "marketplace", "pages", "permalink.php", "photo", "photo.php", "photos", "policies",
            "people", "privacy", "profile.php", "public", "reel", "reels", "search", "settings", "share", "sharer", "sharer.php",
            "stories", "story.php", "videos", "watch",
        },
        "fetch": True,
    },
    "LinkedIn": {
        "domain": "linkedin.com",
        "profile": re.compile(
            r'^(?P<profile>https?://(?:[a-z]{2,3}\.)?linkedin\.com/in/(?P<handle>[^/?#\s]+))(?:/[a-z]{2})?/?(?:[?#].*)?$',
            re.IGNORECASE),
        "reserved": set(),
        "fetch": False,
    },
    "Twitter": {
        "domain": "x.com",
        "profile": re.compile(
            r'^(?P<profile>https?://(?:www\.|mobile\.)?(?:x|twitter)\.com/(?P<handle>[A-Za-z0-9_]{1,15}))/?(?:[?#].*)?$',
            re.IGNORECASE),
        "reserved": {
            "about", "explore", "hashtag", "help", "home", "i", "intent", "login", "messages", "notifications",
            "privacy", "search", "settings", "share", "signup", "tos",
        },
        "fetch": True,
    },
    "Instagram": {
        "domain": "instagram.com",
        "profile": re.compile(
            r'^(?P<profile>https?://(?:www\.)?instagram\.com/(?P<handle>[A-Za-z0-9_.]{1,30}))/?(?:[?#].*)?$',
            re.IGNORECASE),
        "reserved": {
            "about", "accounts", "developer", "direct", "explore", "legal", "p", "privacy", "reel", "reels",
            "stories", "tv", "web",
        },
        "fetch": False,
    },
}

# Signs that a fetched page is a login or consent wall rather than the profile.
login_walls = ("/login", "/accounts/login", "/authwall", "/checkpoint", "/signup", "/i/flow/login")


class sfp_socialprofiles(SpiderFootPlugin):

    meta = {
        'name': "Social Media Profile Finder",
        'summary': "Tries to discover the social media profiles for human names identified.",
        'flags': ["slow", "apikey-optional"],
        'useCases': ["Footprint", "Passive"],
        'categories': ["Social Media"],
        'dataSource': {
            'website': "https://docs.searxng.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://docs.searxng.org/dev/search_api.html",
                "https://www.mojeek.com/services/search/web-search-api/",
                "https://developers.google.com/custom-search/v1/overview",
                "https://learn.microsoft.com/en-us/lifecycle/announcements/bing-search-api-retirement"
            ],
            'apiKeyInstructions': [
                "No key is needed with your own SearXNG instance: set searxng_url and list json in search.formats of the instance's settings.yml (see docs/search.md).",
                "Mojeek: subscribe to the Business or Enterprise plan at https://www.mojeek.com/services/search/web-search-api/ (only those include storage rights) and copy the API key from your account.",
                "Google (until January 1, 2027, existing Custom Search JSON API customers only): visit https://developers.google.com/custom-search/v1/introduction, click 'Get A Key' and connect a project; the key is listed under 'YOUR API KEY'."
            ],
            'favIcon': "https://docs.searxng.org/_static/searxng-wordmark.svg",
            'logo': "https://docs.searxng.org/_static/searxng-wordmark.svg",
            'description': "Searches the web for Facebook, LinkedIn, X and Instagram profiles of the names found, "
            "through whichever search provider is configured: the operator's own SearXNG instance first, "
            "then the Mojeek Search API, then Google's Custom Search JSON API, which Google discontinues on January 1, 2027.",
        }
    }

    # Default options
    opts = {
        "method": "auto",
        "tighten": True,
        "searxng_url": "",
        "searxng_engines": "",
        "searxng_auth_header_secret": "",  # noqa: S105 - option name, not a credential
        "searxng_username": "",
        "searxng_password": "",  # noqa: S105 - option name, not a credential
        "mojeek_api_key": "",
        "google_api_key": "",
        "google_cse_id": GoogleSearch.DEFAULT_CSE_ID,
    }

    # Option descriptions
    optdescs = {
        "method": "Search provider: 'auto' (the first one configured: SearXNG, then Mojeek, then Google until its "
        "2027-01-01 shutdown, moving on to the next if one refuses SpiderFoot), 'searxng', 'mojeek' or 'google'. "
        "Other values, such as the retired 'bing', mean 'auto'.",
        "tighten": "Only report profiles whose search result (title or snippet) or profile page mentions a keyword "
        "of the target's domain names? LinkedIn and Instagram pages cannot be fetched, so for them only the search result counts.",
        "searxng_url": "Base URL of your own SearXNG instance, e.g. https://searx.example.org (json must be in search.formats of its settings.yml).",
        "searxng_engines": "Comma-separated SearXNG engines to ask, e.g. 'yacy' (a YaCy peer you run). Blank: the instance's defaults. "
        "Most of SearXNG's general web engines (duckduckgo, google, bing, brave, startpage) read those search engines' result pages; see docs/search.md.",
        "searxng_auth_header_secret": "Extra header for a reverse proxy in front of the SearXNG instance, written 'Name: value'. Never logged.",  # noqa: S105 - option name, not a credential
        "searxng_username": "Basic-auth user name for a reverse proxy in front of the SearXNG instance.",
        "searxng_password": "Basic-auth password for a reverse proxy in front of the SearXNG instance. Never logged.",  # noqa: S105 - option name, not a credential
        "mojeek_api_key": "Mojeek Search API key, from a Business or Enterprise plan (they include the storage rights SpiderFoot needs).",
        "google_api_key": "Google API Key for social media profile search (the Custom Search JSON API ends on 2027-01-01).",
        "google_cse_id": "Google Custom Search Engine ID.",
    }

    keywords = None
    results = None
    errorState = False
    searcher = None
    method = None
    candidates = None
    failed = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.keywords = None
        self.errorState = False
        self.searcher = None
        self.method = None
        self.candidates = None
        self.failed = list()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["HUMAN_NAME"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["SOCIAL_MEDIA", "RAW_RIR_DATA"]

    def provider(self):
        """The search provider to use, chosen once per scan, or None when none is configured."""
        if self.searcher is not None:
            return self.searcher

        method = str(self.opts["method"]).strip().lower()
        if method not in providers.METHODS:
            # 'bing' was the default, so saved configurations still carry it.
            self.info(f"Search method '{method}' is no longer available (Bing's Web Search API was retired "
                      "on 2025-08-11); using the first configured provider instead.")
            method = "auto"
        self.method = method

        self.candidates = providers.candidates(
            self.sf,
            searxng_url=self.opts["searxng_url"],
            searxng_engines=self.opts["searxng_engines"],
            searxng_auth_header=self.opts["searxng_auth_header_secret"],
            searxng_username=self.opts["searxng_username"],
            searxng_password=self.opts["searxng_password"],
            mojeek_api_key=self.opts["mojeek_api_key"],
            google_api_key=self.opts["google_api_key"],
            google_cse_id=self.opts["google_cse_id"],
            timeout=self.opts.get("_fetchtimeout", 30),
            useragent=self.opts.get("_useragent", "SpiderFoot"),
        )
        self.searcher, problems = providers.choose(self.candidates, method, "sfp_socialprofiles", google_option="google_api_key")
        for problem in problems:
            self.error(problem)
        if self.searcher is not None:
            self.debug(f"Searching through {self.searcher.label}")
        return self.searcher

    def query(self, text):
        """Search for text; with 'auto', move on to the next configured provider when one refuses SpiderFoot for good.

        Args:
            text (str): the query

        Returns:
            tuple: (the provider that answered last, its SearchResponse)
        """
        while True:
            search = self.searcher
            res = search.search(text)
            self.__dataSource__ = search.label

            for note in res.warnings:
                self.info(f"{search.label}: {note}")

            if not res.fatal:
                return search, res

            self.failed.append(search)
            nxt = providers.fallback(self.candidates, self.method, self.failed)
            if nxt is None:
                self.error(f"{search.label} refused the request ({res.error}); not searching again during this scan.")
                self.errorState = True
                return search, res

            self.error(f"{search.label} refused the request ({res.error}); using {nxt.label} for the rest of this scan.")
            self.searcher = nxt

    @staticmethod
    def mentions(text, keyword) -> bool:
        """Whether keyword appears in text as a whole word (not inside a longer name)."""
        return re.search(
            r"(?<![a-zA-Z\-_0-9])" + re.escape(keyword) + r"(?![a-zA-Z\-_0-9])",
            str(text or ""),
            re.IGNORECASE
        ) is not None

    def confirmed(self, site, item, profile) -> bool:
        """Whether the profile is tied to the target: a keyword in its search result, else in its page."""
        if any(self.mentions(item.text, kw) for kw in self.keywords):
            self.debug(f"{profile} confirmed by its search result")
            return True

        if not sites[site]["fetch"]:
            self.debug(f"{profile} not confirmed: its search result has no keyword and {site} pages cannot be fetched")
            return False

        if self.checkForStop():
            return False

        pres = self.sf.fetchUrl(
            profile,
            timeout=self.opts.get("_fetchtimeout", 30),
            useragent=self.opts.get("_useragent", "SpiderFoot"),
        )
        if not pres or pres.get("code") != "200" or not pres.get("content"):
            self.debug(f"{profile} not confirmed: the page could not be fetched (HTTP {pres.get('code') if pres else None})")
            return False

        realpath = urllib.parse.urlparse(str(pres.get("realurl") or "")).path.lower()
        if any(realpath.startswith(w) for w in login_walls):
            self.debug(f"{profile} not confirmed: the page redirected to a login wall")
            return False

        content = pres["content"]
        if not isinstance(content, str):
            content = content.decode("utf-8", errors="replace")
        return any(self.mentions(content, kw) for kw in self.keywords)

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        self.currentEventSrc = event

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        search = self.provider()
        if search is None:
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if self.keywords is None:
            self.keywords = self.sf.domainKeywords(
                self.getTarget().getNames(), self.opts["_internettlds"]
            )
            if len(self.keywords) == 0:
                self.keywords = None

        # A double quote inside the name would end the phrase early.
        name = " ".join(str(eventData).replace('"', " ").split())
        if not name:
            return

        for site, spec in sites.items():
            if self.checkForStop():
                return

            search, res = self.query(f'"{name}" site:{spec["domain"]}')

            if not res.ok and not res.fatal:
                self.error(f"{search.label} search for {site} profiles of {name} failed: {res.error}")

            if not res.items:
                if self.errorState:
                    return
                continue

            # Submit the results for analysis
            evt = SpiderFootEvent("RAW_RIR_DATA", res.to_json(), self.__name__, event)
            self.notifyListeners(evt)

            instances = list()
            for item in res.items:
                m = spec["profile"].match(item.url)
                if not m:
                    self.debug(f"Skipping non-profile result: {item.url}")
                    continue

                handle = m.group("handle")
                if handle is not None and handle.lower() in spec["reserved"]:
                    self.debug(f"Skipping site page: {item.url}")
                    continue

                profile = urllib.parse.unquote(m.group("profile"))
                if profile.lower() in instances:
                    continue
                instances.append(profile.lower())

                # Keywords are empty if the target was an IP, subnet or name.
                if self.opts["tighten"] and self.keywords and not self.confirmed(site, item, profile):
                    continue

                if self.checkForStop():
                    return

                if f"{site}: {profile}".lower() in self.results:
                    continue
                self.results[f"{site}: {profile}".lower()] = True

                self.info(f"Social Media Profile found at {site}: {profile}")
                evt = SpiderFootEvent(
                    "SOCIAL_MEDIA", f"{site}: <SFURL>{profile}</SFURL>", self.__name__, event
                )
                self.notifyListeners(evt)

            if self.errorState:
                return


# End of sfp_socialprofiles class
