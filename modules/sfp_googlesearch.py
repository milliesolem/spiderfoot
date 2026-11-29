# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_googlesearch
# Purpose:      Searches Google for content related to the domain in question.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     07/05/2012
# Copyright:   (c) Steve Micallef 2012
# Licence:     MIT
# -------------------------------------------------------------------------------

from spiderfoot import SpiderFootEvent, SpiderFootPlugin
from spiderfoot.search import GoogleSearch


class sfp_googlesearch(SpiderFootPlugin):

    meta = {
        'name': "Google",
        'summary': "Obtain information from the Google Custom Search API to identify sub-domains and links. "
        "Google discontinues this API on 2027-01-01; sfp_searxng and sfp_mojeek do the same search without it.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://developers.google.com/custom-search",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://developers.google.com/custom-search/v1/overview",
                "https://developers.google.com/custom-search/v1/reference/rest/v1/cse/list",
                "https://cse.google.com/cse"
            ],
            'apiKeyInstructions': [
                "The Custom Search JSON API is closed to new customers; existing customers can use it until January 1, 2027.",
                "Visit https://developers.google.com/custom-search/v1/introduction",
                "Sign in with the Google account that already has Custom Search JSON API access",
                "Click on 'Get A Key'",
                "Connect a Project",
                "The API Key will be listed under 'YOUR API KEY'"
            ],
            'favIcon': "https://www.gstatic.com/devrel-devsite/prod/v2210deb8920cd4a55bd580441aa58e7853afc04b39a9d9ac4198e1cd7fbe04ef/developers/images/favicon.png",
            'logo': "https://www.gstatic.com/devrel-devsite/prod/v2210deb8920cd4a55bd580441aa58e7853afc04b39a9d9ac4198e1cd7fbe04ef/developers/images/favicon.png",
            'description': "Google Custom Search enables you to create a search engine for your website, your blog, or a collection of websites. "
            "The Custom Search JSON API returns its results as JSON. "
            "Google has closed the API to new customers and discontinues it on January 1, 2027 (2027-01-01), "
            "after which this module finds nothing; use sfp_searxng (your own SearXNG instance) or sfp_mojeek instead. "
            "Engines created since January 20, 2026 can only search up to 50 domains.",
        }
    }

    # Default options
    opts = {
        "api_key": "",
        "cse_id": GoogleSearch.DEFAULT_CSE_ID,
        "max_results": 10,
    }

    # Option descriptions
    optdescs = {
        "api_key": "Google API Key for Google search.",
        "cse_id": "Google Custom Search Engine ID.",
        "max_results": "Results to fetch per host, in pages of 10 (each page uses one query of the daily quota; Google returns at most 100).",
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

        if not str(self.opts['api_key']).strip():
            self.error("You enabled sfp_googlesearch but did not set a Google API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug("Already did a search for " + eventData + ", skipping.")
            return

        self.results[eventData] = True

        search = GoogleSearch(
            self.sf,
            api_key=self.opts["api_key"],
            cse_id=self.opts["cse_id"],
            timeout=self.opts["_fetchtimeout"],
            useragent=self.opts["_useragent"],
        )

        # Sites hosted on the domain
        res = search.search(f"site:{eventData}", max_results=self.opts["max_results"])

        if res.fatal:
            self.error(f"{search.label} refused the request ({res.error}); not searching again during this scan.")
            self.errorState = True
        elif not res.ok:
            self.error(f"{search.label} search for {eventData} failed: {res.error}")

        new_links = [u for u in res.urls if u not in self.results]

        # Add new links to results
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

# End of sfp_googlesearch class
