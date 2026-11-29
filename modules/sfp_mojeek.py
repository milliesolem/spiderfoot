# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_mojeek
# Purpose:      Searches the Mojeek Search API for content related to the domain
#               in question.
#
# Licence:      MIT
# -------------------------------------------------------------------------------

from spiderfoot import SpiderFootEvent, SpiderFootPlugin
from spiderfoot.search import MojeekSearch


class sfp_mojeek(SpiderFootPlugin):

    meta = {
        'name': "Mojeek",
        'summary': "Obtain information from the Mojeek Search API, an independent web index, to identify sub-domains and links.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://www.mojeek.com/services/search/web-search-api/",
            'model': "COMMERCIAL_ONLY",
            'references': [
                "https://www.mojeek.com/support/api/search/request_parameters.html",
                "https://www.mojeek.com/support/api/search/json_response.html",
                "https://www.mojeek.com/support/search-operators.html",
                "https://www.mojeek.com/about/legal/api-terms.html"
            ],
            'apiKeyInstructions': [
                "Visit https://www.mojeek.com/services/search/web-search-api/",
                "Subscribe to the Business or Enterprise plan: only those have the storage rights that keeping results in SpiderFoot's scan database needs (the Startup plan allows caching for one hour)",
                "The API key is shown in your Mojeek account"
            ],
            'favIcon': "https://www.mojeek.com/favicon.ico",
            'logo': "https://www.mojeek.com/favicon.ico",
            'description': "Mojeek is a search engine with its own independent index of the web. "
            "Its Search API returns URLs, titles and snippets as JSON and supports site: (with a word beside it) and other operators. "
            "Mojeek's API terms forbid storing results without a plan with storage rights, which the Business "
            "and Enterprise plans include.",
        }
    }

    # Default options
    opts = {
        "api_key": "",
        "max_results": 10,
    }

    # Option descriptions
    optdescs = {
        "api_key": "Mojeek Search API key, from a Business or Enterprise plan (they include the storage rights SpiderFoot needs).",
        "max_results": "Results to fetch per host, in pages of 10 (each page is one billed request).",
    }

    # Target
    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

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

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        search = MojeekSearch(
            self.sf,
            api_key=self.opts["api_key"],
            timeout=self.opts.get("_fetchtimeout", 30),
            useragent=self.opts.get("_useragent", "SpiderFoot"),
        )

        if not search.configured:
            self.error("You enabled sfp_mojeek but did not set a Mojeek API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug("Already did a search for " + eventData + ", skipping.")
            return

        self.results[eventData] = True

        # Pages on the host. Mojeek's site: needs a word with it; the
        # domain's own name is on nearly every page of the site
        # (blog.mojeek.com/2023/08/mojeek-operators-a-guide.html:
        # "site:example.com example").
        tlds = self.opts.get("_internettlds")
        keyword = (self.sf.domainKeyword(eventData, tlds) if isinstance(tlds, list) and tlds else None) or eventData
        res = search.search(f"site:{eventData} {keyword}", max_results=self.opts["max_results"])

        if res.fatal:
            self.error(f"{search.label} refused the request ({res.error}); not searching again during this scan.")
            self.errorState = True
        elif not res.ok:
            self.error(f"{search.label} search for {eventData} failed: {res.error}")

        new_links = [u for u in res.urls if u not in self.results]

        for link in new_links:
            self.results[link] = True

        # Only the searched host and its sub-domains: a bare endswith()
        # would also accept e.g. notspiderfoot.net for spiderfoot.net.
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

# End of sfp_mojeek class
