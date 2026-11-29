# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_pastebin
# Purpose:      Searches the web (SearXNG, Mojeek or Google) for PasteBin content
#               related to the domain in question.
#
# Author:      Steve Micallef <steve@binarypool.com> and ShellCodeNoobx
#
# Created:     20/03/2014
# Copyright:   (c) Steve Micallef 2014
# Licence:     MIT
# -------------------------------------------------------------------------------

import re

from spiderfoot import SpiderFootEvent, SpiderFootPlugin
from spiderfoot import search as providers
from spiderfoot.search import GoogleSearch


class sfp_pastebin(SpiderFootPlugin):

    meta = {
        'name': "PasteBin",
        'summary': "PasteBin search (through your SearXNG instance, the Mojeek Search API or Google) to identify related content.",
        'flags': ["apikey-optional"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Leaks, Dumps and Breaches"],
        'dataSource': {
            'website': "https://pastebin.com/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://pastebin.com/doc_api",
                "https://pastebin.com/faq",
                "https://docs.searxng.org/dev/search_api.html",
                "https://www.mojeek.com/services/search/web-search-api/",
                "https://developers.google.com/custom-search/v1/overview"
            ],
            'apiKeyInstructions': [
                "No key is needed with your own SearXNG instance: set searxng_url and list json in search.formats of the instance's settings.yml (see docs/search.md).",
                "Mojeek: subscribe to the Business or Enterprise plan at https://www.mojeek.com/services/search/web-search-api/ (only those include storage rights) and copy the API key from your account.",
                "Google (until January 1, 2027, existing Custom Search JSON API customers only): visit https://developers.google.com/custom-search/v1/introduction, click 'Get A Key' and connect a project; the key is listed under 'YOUR API KEY'."
            ],
            'favIcon': "https://pastebin.com/favicon.ico",
            'logo': "https://pastebin.com/favicon.ico",
            'description': "Pastebin is a website where you can store any text online for easy sharing. "
            "The website is mainly used by programmers to store pieces of source code or "
            "configuration information, but anyone is more than welcome to paste any type of text. "
            "The idea behind the site is to make it more convenient for people to share large amounts of text online. "
            "Pastes are found through whichever search provider is configured: the operator's own SearXNG instance first, "
            "then the Mojeek Search API, then Google's Custom Search JSON API, which Google discontinues on January 1, 2027.",
        }
    }

    # Default options
    opts = {
        "method": "auto",
        "searxng_url": "",
        "searxng_engines": "",
        "searxng_auth_header_secret": "",  # noqa: S105 - option name, not a credential
        "searxng_username": "",
        "searxng_password": "",  # noqa: S105 - option name, not a credential
        "mojeek_api_key": "",
        "api_key": "",
        "cse_id": GoogleSearch.DEFAULT_CSE_ID
    }

    # Option descriptions
    optdescs = {
        "method": "Search provider: 'auto' (the first one configured: SearXNG, then Mojeek, then Google until its "
        "2027-01-01 shutdown, moving on to the next if one refuses SpiderFoot), 'searxng', 'mojeek' or 'google'.",
        "searxng_url": "Base URL of your own SearXNG instance, e.g. https://searx.example.org (json must be in search.formats of its settings.yml).",
        "searxng_engines": "Comma-separated SearXNG engines to ask, e.g. 'yacy' (a YaCy peer you run). Blank: the instance's defaults. "
        "Most of SearXNG's general web engines (duckduckgo, google, bing, brave, startpage) read those search engines' result pages; see docs/search.md.",
        "searxng_auth_header_secret": "Extra header for a reverse proxy in front of the SearXNG instance, written 'Name: value'. Never logged.",  # noqa: S105 - option name, not a credential
        "searxng_username": "Basic-auth user name for a reverse proxy in front of the SearXNG instance.",
        "searxng_password": "Basic-auth password for a reverse proxy in front of the SearXNG instance. Never logged.",  # noqa: S105 - option name, not a credential
        "mojeek_api_key": "Mojeek Search API key, from a Business or Enterprise plan (they include the storage rights SpiderFoot needs).",
        "api_key": "Google API Key for PasteBin search (the Custom Search JSON API ends on 2027-01-01).",
        "cse_id": "Google Custom Search Engine ID.",
    }

    domains = {
        'pastebin': "pastebin.com"
    }

    # A paste is pastebin.com/<8 character id>, optionally under /raw/.
    # Anything else (user pages, archive, docs) is not a paste.
    pasteRegex = re.compile(r'^https?://(?:www\.)?pastebin\.com/(?:raw/)?([A-Za-z0-9]{8})/?(?:[?#].*)?$')

    results = None
    errorState = False
    searcher = None
    method = None
    candidates = None
    failed = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.searcher = None
        self.method = None
        self.candidates = None
        self.failed = list()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["DOMAIN_NAME", "INTERNET_NAME", "EMAILADDR"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["LEAKSITE_CONTENT", "LEAKSITE_URL"]

    def mentions(self, content, term):
        """Whether term appears in content as a whole word (not inside a longer name)."""
        return re.search(
            r"(?<![a-zA-Z\-\_0-9])" + re.escape(term) + r"(?![a-zA-Z\-\_0-9])",
            content,
            re.IGNORECASE
        ) is not None

    def provider(self):
        """The search provider to use, chosen once per scan, or None when none is configured."""
        if self.searcher is not None:
            return self.searcher

        method = str(self.opts["method"]).strip().lower()
        if method not in providers.METHODS:
            self.info(f"Search method '{method}' is not known; using the first configured provider instead.")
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
            google_api_key=self.opts["api_key"],
            google_cse_id=self.opts["cse_id"],
            timeout=self.opts.get("_fetchtimeout", 30),
            useragent=self.opts.get("_useragent", "SpiderFoot"),
        )
        self.searcher, problems = providers.choose(self.candidates, method, "sfp_pastebin", google_option="api_key")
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

    def handleEvent(self, event):
        eventData = event.data

        if self.errorState:
            return

        search = self.provider()
        if search is None:
            self.errorState = True
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        # A double quote inside the term would end the phrase early.
        term = str(eventData).replace('"', "").strip()
        if not term:
            return

        for dom in list(self.domains.keys()):
            target = self.domains[dom]
            search, res = self.query(f'site:{target} "{term}"')

            if not res.ok and not res.fatal:
                self.error(f"{search.label} search for {target} pastes mentioning {eventData} failed: {res.error}")

            pasteIds = list()
            for link in res.urls:
                m = self.pasteRegex.match(str(link))
                if not m:
                    self.debug(f"Ignoring non-paste link: {link}")
                    continue

                pasteId = m.group(1)
                if pasteId in self.results or pasteId in pasteIds:
                    continue

                pasteIds.append(pasteId)

            for pasteId in pasteIds:
                self.results[pasteId] = True

                if self.checkForStop():
                    return

                link = f"https://{target}/{pasteId}"
                self.debug("Found a link: " + link)

                paste = self.sf.fetchUrl(f"https://{target}/raw/{pasteId}", timeout=self.opts['_fetchtimeout'],
                                         useragent=self.opts['_useragent'])

                if not paste or paste['code'] != '200' or not paste['content']:
                    self.debug(f"Ignoring {link} as no data returned")
                    continue

                # fetchUrl hands back bytes when the body is neither UTF-8 nor ASCII.
                content = paste['content']
                if isinstance(content, bytes):
                    content = content.decode('utf-8', errors='replace')

                if not self.mentions(content, eventData):
                    continue

                evt1 = SpiderFootEvent("LEAKSITE_URL", link, self.__name__, event)
                self.notifyListeners(evt1)

                evt2 = SpiderFootEvent("LEAKSITE_CONTENT", content, self.__name__, evt1)
                self.notifyListeners(evt2)

            if self.errorState:
                return

# End of sfp_pastebin class
