# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_subdomain_takeover
# Purpose:     Check if affiliated subdomains are vulnerable to takeover
#              using the fingerprints.json list from subjack by haccer:
#              - https://github.com/haccer/subjack/blob/master/subjack/fingerprints.json
#
# Author:      <bcoles@gmail.com>
#
# Created:     2020-06-21
# Copyright:   (c) bcoles 2020
# Licence:     MIT
# -------------------------------------------------------------------------------

import json

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

# subjack moved the list into its Go package (and embeds it) in March 2026;
# the old top-level master/fingerprints.json now answers 404.
FINGERPRINTS_URL = "https://raw.githubusercontent.com/haccer/subjack/master/subjack/fingerprints.json"
# Bumped with the URL so a cached copy of the old 404 page is never reused.
FINGERPRINTS_CACHE = "subjack-fingerprints-v2"


class sfp_subdomain_takeover(SpiderFootPlugin):

    meta = {
        'name': "Subdomain Takeover Checker",
        'summary': "Check if affiliated subdomains are vulnerable to takeover.",
        'flags': [],
        'useCases': ["Footprint", "Investigate"],
        'categories': ["Crawling and Scanning"]
    }

    # Default options
    opts = {
    }

    # Option descriptions
    optdescs = {
    }

    results = None
    errorState = False
    fingerprints = list()

    # Initialize module and module options
    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.fingerprints = list()

        for opt in userOpts.keys():
            self.opts[opt] = userOpts[opt]

        content = self.sf.cacheGet(FINGERPRINTS_CACHE, 48)
        fromCache = content is not None
        if content is None:
            res = self.sf.fetchUrl(FINGERPRINTS_URL, timeout=30, useragent="SpiderFoot")

            if not res or res['code'] != "200" or not res['content']:
                self.error(f"Unable to fetch {FINGERPRINTS_URL}")
                self.errorState = True
                return

            content = res['content']

        try:
            fingerprints = json.loads(content)
        except Exception as e:
            self.error(f"Unable to parse subdomain takeover fingerprints list: {e}")
            self.errorState = True
            return

        if not isinstance(fingerprints, list):
            self.error("Unexpected subdomain takeover fingerprints list format")
            self.errorState = True
            return

        self.fingerprints = [f for f in fingerprints if isinstance(f, dict)]

        if not fromCache:
            self.sf.cachePut(FINGERPRINTS_CACHE, content)

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["AFFILIATE_INTERNET_NAME", "AFFILIATE_INTERNET_NAME_UNRESOLVED"]

    # What events this module produces
    def producedEvents(self):
        return ["AFFILIATE_INTERNET_NAME_HIJACKABLE"]

    def matchesCname(self, data, hostname):
        """Does the hostname match one of the service's CNAME patterns?

        Empty patterns mark body-only services in subjack and never match.
        """
        for cname in data.get("cname") or []:
            if cname and cname.lower() in hostname.lower():
                return True
        return False

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventName == "AFFILIATE_INTERNET_NAME":
            pages = dict()
            for data in self.fingerprints:
                service = data.get("service")
                fingerprints = [f for f in data.get("fingerprint") or [] if f]

                # NXDOMAIN-only services (no page fingerprint) cannot be checked over HTTP
                if not fingerprints:
                    continue

                if not self.matchesCname(data, eventData):
                    continue

                for proto in ["https", "http"]:
                    if self.checkForStop():
                        return

                    if proto not in pages:
                        res = self.sf.fetchUrl(
                            f"{proto}://{eventData}/",
                            timeout=15,
                            useragent=self.opts['_useragent'],
                            verify=False
                        )
                        pages[proto] = res['content'] if res else None

                    content = pages[proto]
                    if not content:
                        continue

                    for fingerprint in fingerprints:
                        if fingerprint in content:
                            self.info(f"{eventData} appears to be vulnerable to takeover on {service}")
                            evt = SpiderFootEvent("AFFILIATE_INTERNET_NAME_HIJACKABLE", eventData, self.__name__, event)
                            self.notifyListeners(evt)
                            return

        if eventName == "AFFILIATE_INTERNET_NAME_UNRESOLVED":
            for data in self.fingerprints:
                service = data.get("service")

                if not data.get("nxdomain"):
                    continue

                if not self.matchesCname(data, eventData):
                    continue

                self.info(f"{eventData} appears to be vulnerable to takeover on {service}")
                evt = SpiderFootEvent("AFFILIATE_INTERNET_NAME_HIJACKABLE", eventData, self.__name__, event)
                self.notifyListeners(evt)
                return

# End of sfp_subdomain_takeover class
