# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_viewdns
# Purpose:     Reverse Whois lookups using ViewDNS.info API.
#
# Author:      Steve Micallef
#
# Created:     08/09/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_viewdns(SpiderFootPlugin):

    meta = {
        'name': "ViewDNS.info",
        'summary': "Identify co-hosted websites and perform reverse Whois lookups using ViewDNS.info.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://viewdns.info/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://viewdns.info/api/documentation/",
                "https://viewdns.info/api/reverse-ip-lookup/",
                "https://viewdns.info/api/reverse-ns-lookup/",
                "https://viewdns.info/api/reverse-whois-lookup/"
            ],
            'apiKeyInstructions': [
                "Visit https://viewdns.info/api",
                "Select a plan",
                "Register an account",
                "Navigate to https://viewdns.info/api/dashboard/",
                "The API key is listed under 'API Key'"
            ],
            'favIcon': "https://viewdns.info/apple-touch-icon.png",
            'logo': "https://viewdns.info/images/viewdns_logo.gif",
            'description': "The ViewDNS.info API allows webmasters to integrate the tools provided by ViewDNS.info "
            "into their own sites in a simple and effective manner.",
        }
    }

    opts = {
        "api_key": "",
        "verify": True,
        "maxcohost": 100,
        "cohostsamedomain": False,
        "maxpages": 10
    }

    optdescs = {
        "api_key": "ViewDNS.info API key.",
        "verify": "Verify co-hosts are valid by checking if they still resolve to the shared IP.",
        "maxcohost": "Stop reporting co-hosted sites after this many are found, as it would likely indicate web hosting.",
        "cohostsamedomain": "Treat co-hosted sites on the same target domain as co-hosting?",
        "maxpages": "Maximum number of result pages to fetch per lookup (each page costs one API credit; reverse Whois pages hold 1,000 domains)."
    }

    results = None
    errorState = False
    cohostcount = 0

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.cohostcount = 0

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "EMAILADDR",
            "IP_ADDRESS",
            "PROVIDER_DNS"
        ]

    def producedEvents(self):
        return [
            'AFFILIATE_INTERNET_NAME',
            'AFFILIATE_DOMAIN_NAME',
            'CO_HOSTED_SITE'
        ]

    def queryPage(self, qry, querytype, page=1):
        """Fetch one page of a ViewDNS.info lookup.

        Args:
            qry (str): search term
            querytype (str): reverseip, reversens or reversewhois
            page (int): result page

        Returns:
            dict: the 'response' object of the API reply, or None
        """
        attr = {
            'reverseip': 'host',
            'reversens': 'ns',
            'reversewhois': 'q',
        }.get(querytype)

        if not attr:
            return None

        params = urllib.parse.urlencode({
            'apikey': self.opts['api_key'],
            attr: qry,
            'page': page,
            'output': 'json',
        })

        res = self.sf.fetchUrl(
            f"https://api.viewdns.info/{querytype}/?{params}",
            timeout=self.opts['_fetchtimeout'],
            useragent="SpiderFoot"
        )

        if res['code'] in ["400", "401", "402", "403", "429", "500"]:
            reason = ""
            try:
                reason = json.loads(res['content'])['error']['message']
            except Exception:
                pass
            self.error(f"ViewDNS.info API key seems to have been rejected or you have exceeded usage limits. {reason}".strip())
            self.errorState = True
            return None

        if not res['content']:
            self.info(f"No ViewDNS.info data found for {qry}")
            return None

        if res['content'].strip() == 'Query limit reached for the supplied API key.':
            self.error("ViewDNS.info API usage limit exceeded.")
            self.errorState = True
            return None

        try:
            info = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from ViewDNS.info: {e}")
            return None

        if not isinstance(info, dict):
            self.error("Unexpected response from ViewDNS.info.")
            return None

        if info.get('success') is False:
            error = info.get('error') or {}
            self.error(f"Error querying ViewDNS.info: {error.get('message', 'Unknown error')}")
            self.errorState = True
            return None

        if not info.get("query"):
            self.error("Error querying ViewDNS.info. Could be unavailable right now.")
            self.errorState = True
            return None

        response = info.get("response")

        if not response or not isinstance(response, dict):
            return None

        if response.get("error"):
            self.error(f"Error querying ViewDNS.info: {response.get('error')}")
            return None

        return response

    def query(self, qry, querytype):
        """Fetch every page of a ViewDNS.info lookup.

        Reverse IP and reverse NS lookups stop early once more results than
        maxcohost have been seen, since those are discarded anyway.

        Args:
            qry (str): search term
            querytype (str): reverseip, reversens or reversewhois

        Returns:
            list: result records
        """
        if querytype == "reversewhois":
            responsekey = "matches"
            pagesize = 1000
        elif querytype in ["reverseip", "reversens"]:
            responsekey = "domains"
            pagesize = 10000
        else:
            return []

        accum = list()

        for page in range(1, int(self.opts['maxpages']) + 1):
            response = self.queryPage(qry, querytype, page)

            if not response:
                break

            items = response.get(responsekey) or []
            if not isinstance(items, list):
                break

            accum.extend(items)

            try:
                total_pages = int(response.get('total_pages'))
            except (TypeError, ValueError):
                total_pages = page + 1 if len(items) >= pagesize else page

            if not items or page >= total_pages:
                break

            if querytype != "reversewhois" and len(accum) > self.opts['maxcohost']:
                break

            if self.checkForStop():
                break

            self.debug(f"Looping at ViewDNS page {page + 1}")

        return accum

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {event.module}")

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_viewdns but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName == "EMAILADDR":
            ident = "reversewhois"
            valkey = "domain"
        elif eventName == "IP_ADDRESS":
            ident = "reverseip"
            valkey = "name"
        elif eventName == "PROVIDER_DNS":
            if not self.getTarget().matches(eventData):
                self.debug(f"DNS provider {eventData} not related to target, skipping")
                return
            ident = "reversens"
            valkey = "domain"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        rec = self.query(eventData, ident)

        if not rec:
            return

        # Leave out registrar parking sites, and other highly used IPs
        if eventName in ["IP_ADDRESS", "IPV6_ADDRESS"] and len(rec) > self.opts['maxcohost']:
            self.debug(f"IP address {eventData} has {len(rec)} co-hosts; larger than {self.opts['maxcohost']}, skipping")
            return

        myres = list()

        # The target's own domains are neither affiliates nor co-hosts.
        # Compared with the target's names rather than matches(), which
        # treats every value as related for name/username/phone targets.
        names = self.getTarget().getNames()

        for r in rec:
            if not isinstance(r, dict):
                continue

            h = r.get(valkey)

            if not h or not isinstance(h, str):
                continue

            if h.lower() in self.results:
                continue

            if h.lower() in myres:
                continue

            if h.lower() in ["demo1.com", "demo2.com", "demo3.com", "demo4.com", "demo5.com"]:
                continue

            if eventName == "EMAILADDR" and h.lower() in names:
                self.debug(f"Skipping {h}, it is the target itself")
                continue

            if eventName != "EMAILADDR" and not self.opts['cohostsamedomain']:
                if [n for n in names if h.lower() == n or h.lower().endswith("." + n) or n.endswith("." + h.lower())]:
                    self.debug(f"Skipping {h} because it is on the same domain.")
                    continue

            myres.append(h.lower())

        for domain in myres:
            if eventName == "EMAILADDR":
                e = SpiderFootEvent("AFFILIATE_INTERNET_NAME", domain, self.__name__, event)
                self.notifyListeners(e)

                if self.sf.isDomain(domain, self.opts['_internettlds']):
                    evt = SpiderFootEvent('AFFILIATE_DOMAIN_NAME', domain, self.__name__, event)
                    self.notifyListeners(evt)
            else:
                if self.cohostcount >= self.opts['maxcohost']:
                    continue

                if eventName in ["IP_ADDRESS", "IPV6_ADDRESS"] and self.opts['verify'] and not self.sf.validateIP(domain, eventData):
                    self.debug(f"Host {domain} no longer resolves to IP address: {eventData}")
                    continue

                self.cohostcount += 1

                e = SpiderFootEvent("CO_HOSTED_SITE", domain, self.__name__, event)
                self.notifyListeners(e)

# End of sfp_viewdns class
