# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_searxng
# Purpose:      Searches the operator's own SearXNG instance for content related
#               to the domain in question.
#
# Licence:      MIT
# -------------------------------------------------------------------------------

from spiderfoot import SpiderFootEvent, SpiderFootPlugin
from spiderfoot.search import SearXNG


class sfp_searxng(SpiderFootPlugin):

    meta = {
        'name': "SearXNG",
        'summary': "Search your own SearXNG instance through its JSON API to identify sub-domains and links.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://docs.searxng.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://docs.searxng.org/dev/search_api.html",
                "https://docs.searxng.org/admin/settings/settings_search.html",
                "https://docs.searxng.org/admin/searx.limiter.html",
                "https://github.com/searxng/searxng"
            ],
            'favIcon': "https://docs.searxng.org/_static/searxng-wordmark.svg",
            'logo': "https://docs.searxng.org/_static/searxng-wordmark.svg",
            'description': "SearXNG is a free, self-hosted metasearch engine that passes a query to the search engines "
            "it is configured for and merges their results. "
            "This module asks the operator's own instance through its JSON API; there is no default instance. "
            "The instance must list json in search.formats of its settings.yml, and its limiter must let "
            "SpiderFoot through (pass_ip in limiter.toml) or be off. "
            "Not every engine honours site:, so the engines option matters. "
            "Which engines the instance asks is the operator's choice; most of SearXNG's general web engines read "
            "other search engines' result pages, which their terms may not allow (see docs/search.md).",
        }
    }

    # Default options
    opts = {
        "url": "",
        "engines": "",
        "categories": "",
        "language": "",
        "safesearch": "",
        "auth_header_secret": "",  # noqa: S105 - option name, not a credential
        "username": "",
        "password": "",  # noqa: S105 - option name, not a credential
        "max_results": 20,
    }

    # Option descriptions
    optdescs = {
        "url": "Base URL of your SearXNG instance, e.g. https://searx.example.org (json must be in search.formats of its settings.yml).",
        "engines": "Comma-separated SearXNG engines to ask, e.g. 'yacy' (a YaCy peer you run). Blank: the instance's defaults. Unknown names are ignored by the instance. "
        "Most of SearXNG's general web engines (duckduckgo, google, bing, brave, startpage) read those search engines' result pages; see docs/search.md.",
        "categories": "Comma-separated SearXNG categories, e.g. 'general'. Blank: the instance's defaults.",
        "language": "Search language code (e.g. en, en-US, all or auto). Blank: the instance's default.",
        "safesearch": "Safe search level: 0 (off), 1 (moderate) or 2 (strict). Blank: the instance's default.",
        "auth_header_secret": "Extra header for a reverse proxy in front of the instance, written 'Name: value' (e.g. 'Authorization: Bearer <token>'). Never logged.",  # noqa: S105 - option name, not a credential
        "username": "Basic-auth user name for a reverse proxy in front of the instance.",
        "password": "Basic-auth password for a reverse proxy in front of the instance. Never logged.",  # noqa: S105 - option name, not a credential
        "max_results": "Results to collect per host. SearXNG pages hold 10 to 30 results; each further page (at most 5) is another round of queries to the instance's engines.",
    }

    # Target
    results = None
    errorState = False
    searcher = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.searcher = None

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["INTERNET_NAME"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["LINKED_URL_INTERNAL", "RAW_RIR_DATA"]

    def provider(self):
        """The instance, built once per scan so unresponsive engines are reported once."""
        if self.searcher is None:
            self.searcher = SearXNG(
                self.sf,
                base_url=self.opts["url"],
                engines=self.opts["engines"],
                categories=self.opts["categories"],
                language=self.opts["language"],
                safesearch=self.opts["safesearch"],
                auth_header=self.opts["auth_header_secret"],
                username=self.opts["username"],
                password=self.opts["password"],
                timeout=self.opts.get("_fetchtimeout", 30),
                useragent=self.opts.get("_useragent", "SpiderFoot"),
            )
        return self.searcher

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        search = self.provider()
        if not search.configured:
            self.error(f"You enabled sfp_searxng but it cannot be used: {search.problem}.")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug("Already did a search for " + eventData + ", skipping.")
            return

        self.results[eventData] = True

        # Sites hosted on the domain
        res = search.search(f"site:{eventData}", max_results=self.opts["max_results"])

        for note in res.warnings:
            self.info(f"{search.label}: {note}")

        if res.fatal:
            self.error(f"{search.label} refused the request ({res.error}); not searching again during this scan.")
            self.errorState = True
        elif not res.ok:
            self.error(f"{search.label} search for {eventData} failed: {res.error}")

        new_links = [u for u in res.urls if u not in self.results]

        for link in new_links:
            self.results[link] = True

        # Only the searched host and its sub-domains: engines that ignore
        # site: return anything, and a bare endswith() would also accept
        # e.g. notspiderfoot.net for spiderfoot.net.
        target = eventData.lower()
        internal_links = list()
        for link in sorted(new_links):
            host = self.sf.urlFQDN(link).lower()
            if host == target or host.endswith("." + target):
                internal_links.append(link)
        for link in internal_links:
            self.debug("Found a link: " + link)

            evt = SpiderFootEvent("LINKED_URL_INTERNAL", link, self.__name__, event)
            self.notifyListeners(evt)

        if internal_links:
            evt = SpiderFootEvent("RAW_RIR_DATA", res.to_json(), self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_searxng class
