# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_reversewhois
# Purpose:      Reverse Whois lookups on domain names using the ViewDNS.info
#               Reverse Whois API, the service behind reversewhois.io.
#
# Author:      TheTechromancer
#
# Created:     05/20/2021
# Copyright:   (c) Steve Micallef 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_reversewhois(SpiderFootPlugin):

    meta = {
        "name": "ReverseWhois",
        "summary": "Find other domains registered with the target domain's Whois details, "
        "using the ViewDNS.info Reverse Whois API (the service behind reversewhois.io).",
        "flags": ["apikey"],
        "useCases": ["Investigate", "Passive"],
        "categories": ["Search Engines"],
        "dataSource": {
            "website": "https://viewdns.info/",
            "model": "FREE_AUTH_LIMITED",
            "references": [
                "https://viewdns.info/api/reverse-whois-lookup/",
                "https://www.reversewhois.io/"
            ],
            "apiKeyInstructions": [
                "Visit https://viewdns.info/api/",
                "Select a plan",
                "Register an account",
                "Navigate to https://viewdns.info/api/dashboard/",
                "The API key is listed under 'API Key' (the same key sfp_viewdns uses)"
            ],
            "favIcon": "https://www.reversewhois.io/dist/img/favicon-32x32.png",
            "logo": "https://www.reversewhois.io/dist/img/favicon-96x96.png",
            "description": "ReverseWhois finds domain names owned by an individual or company, "
            "based on names, e-mail addresses or domain names found in Whois records.\n"
            "The reversewhois.io web form now requires a CAPTCHA, so this module uses the "
            "ViewDNS.info Reverse Whois API that serves the same data.",
        }
    }

    # Default options
    opts = {
        "api_key": "",
        "maxpages": 5
    }

    # Option descriptions
    optdescs = {
        "api_key": "ViewDNS.info API key.",
        "maxpages": "Maximum number of result pages (1,000 domains each) to fetch per domain."
    }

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
        return ["DOMAIN_NAME"]

    # What events this module produces
    def producedEvents(self):
        return ["AFFILIATE_INTERNET_NAME", "AFFILIATE_DOMAIN_NAME", "DOMAIN_REGISTRAR"]

    # Fetch one page of reverse whois matches
    # https://viewdns.info/api/reverse-whois-lookup/
    def queryPage(self, qry, page=1):
        params = urllib.parse.urlencode({
            'apikey': self.opts['api_key'],
            'q': qry,
            'page': page,
            'output': 'json',
        })

        res = self.sf.fetchUrl(
            f"https://api.viewdns.info/reversewhois/?{params}",
            timeout=self.opts.get("_fetchtimeout", 30),
            useragent="SpiderFoot"
        )

        if res["code"] in ["400", "401", "402", "403", "429", "500"]:
            self.error("ViewDNS.info API key seems to have been rejected or you have exceeded usage limits.")
            self.errorState = True
            return None

        if not res["content"]:
            self.info(f"No ReverseWhois info found for {qry}")
            return None

        if res["content"].strip() == "Query limit reached for the supplied API key.":
            self.error("ViewDNS.info API usage limit exceeded.")
            self.errorState = True
            return None

        try:
            info = json.loads(res["content"])
        except Exception as e:
            self.error(f"Error processing JSON response from ViewDNS.info: {e}")
            return None

        if not isinstance(info, dict):
            return None

        if info.get("success") is False:
            error = info.get("error") or {}
            self.error(f"Error querying ViewDNS.info: {error.get('message', 'Unknown error')}")
            self.errorState = True
            return None

        response = info.get("response")
        if not isinstance(response, dict):
            return None

        if response.get("error"):
            self.debug(f"ViewDNS.info could not search {qry}: {response.get('error')}")
            return None

        return response

    # Search ReverseWhois
    def query(self, qry):
        matches = list()

        for page in range(1, int(self.opts["maxpages"]) + 1):
            response = self.queryPage(qry, page)
            if not response:
                break

            items = response.get("matches") or []
            if not isinstance(items, list):
                break

            matches.extend([m for m in items if isinstance(m, dict)])

            try:
                total_pages = int(response.get("total_pages"))
            except (TypeError, ValueError):
                total_pages = page

            if not items or page >= total_pages or self.checkForStop():
                break

        if not matches:
            self.info(f"No ReverseWhois info found for {qry}")

        return matches

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "":
            self.error("You enabled sfp_reversewhois but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        domains = list()
        registrars = list()

        for match in self.query(eventData):
            domain = match.get("domain")
            if not domain or not isinstance(domain, str):
                continue

            domain = domain.strip().lower()

            # The searched domain itself: its registrar is the target's registrar
            if domain == eventData.lower():
                registrar = match.get("registrar")
                if registrar and isinstance(registrar, str) and registrar.strip() not in registrars:
                    registrars.append(registrar.strip())
                continue

            if domain not in domains:
                domains.append(domain)

        for domain in domains:
            # if this domain isn't the main target
            if self.getTarget().matches(domain, includeChildren=False):
                continue

            e = SpiderFootEvent("AFFILIATE_INTERNET_NAME", domain, self.__name__, event)
            self.notifyListeners(e)

            if self.sf.isDomain(domain, self.opts["_internettlds"]):
                evt = SpiderFootEvent("AFFILIATE_DOMAIN_NAME", domain, self.__name__, event)
                self.notifyListeners(evt)

        for registrar in registrars:
            e = SpiderFootEvent("DOMAIN_REGISTRAR", registrar, self.__name__, event)
            self.notifyListeners(e)

# End of sfp_reversewhois class
