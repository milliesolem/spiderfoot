# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_whoxy
# Purpose:      Query whoxy.com using their API.
#
# Author:      Steve Micallef
#
# Created:     03/09/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_whoxy(SpiderFootPlugin):

    meta = {
        'name': "Whoxy",
        'summary': "Reverse Whois lookups using Whoxy.com.",
        'flags': ["apikey"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://www.whoxy.com/",
            'model': "COMMERCIAL_ONLY",
            'references': [
                "https://www.whoxy.com/reverse-whois/",
                "https://www.whoxy.com/whois-history/",
                "https://www.whoxy.com/free-whois-api/"
            ],
            'apiKeyInstructions': [
                "Visit https://www.whoxy.com/reverse-whois/",
                "Sign up for a free account and buy Reverse Whois API credits (pay as you go)",
                "The API key is listed under Account Manager > API Settings"
            ],
            'favIcon': "https://www.whoxy.com/favicon.ico",
            'logo': "https://www.whoxy.com/images/logo.png",
            'description': "Whois API is a hosted web service that returns well-parsed WHOIS fields "
            "to your application in popular XML & JSON formats per HTTP request. "
            "Leave all the hard work to us, as you need not worry about the query limit and "
            "restrictions imposed by various domain registrars.",
        }
    }

    # Default options
    opts = {
        "api_key": "",
        "maxpages": 10
    }

    # Option descriptions
    optdescs = {
        "api_key": "Whoxy.com API key.",
        "maxpages": "Maximum number of result batches (up to 100 domains each, one API credit each) to fetch per e-mail address.",
    }

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["EMAILADDR"]

    # What events this module produces
    def producedEvents(self):
        return ['AFFILIATE_INTERNET_NAME', 'AFFILIATE_DOMAIN_NAME']

    # Fetch one batch of Whoxy reverse whois results
    # https://www.whoxy.com/reverse-whois/
    def queryPage(self, qry, querytype, search_after=None):
        params = {
            'key': self.opts['api_key'],
            'reverse': 'whois',
            querytype: qry,
        }

        if search_after:
            params['search_after'] = search_after

        res = self.sf.fetchUrl(
            "https://api.whoxy.com/?" + urllib.parse.urlencode(params),
            timeout=self.opts['_fetchtimeout'],
            useragent="SpiderFoot"
        )

        if res['code'] in ["400", "401", "402", "403", "429", "500"]:
            self.error("Whoxy API key seems to have been rejected or you have exceeded usage limits.")
            self.errorState = True
            return None

        if not res['content']:
            self.info(f"No Whoxy info found for {qry}")
            return None

        try:
            info = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from Whoxy: {e}")
            return None

        if not isinstance(info, dict):
            self.error("Unexpected response from Whoxy.")
            return None

        if str(info.get("status", 0)) != "1":
            reason = str(info.get('status_reason', 'Unknown'))

            # An invalid or expired cursor only ends this search; the docs say
            # to restart without search_after, which would repeat paid batches.
            if search_after and 'cursor' in reason.lower():
                self.info(f"Whoxy stopped paginating {qry}: {reason}")
                return None

            self.error(f"Error querying Whoxy: {reason}")
            self.errorState = True
            return None

        return info

    # Search Whoxy, following the search_after cursor between batches
    def query(self, qry, querytype):
        accum = list()
        search_after = None

        for page in range(1, int(self.opts['maxpages']) + 1):
            info = self.queryPage(qry, querytype, search_after)

            if info is None:
                break

            results = info.get('search_result') or []
            if not isinstance(results, list):
                break

            accum.extend(results)

            search_after = info.get('search_after')
            if not results or not search_after:
                break

            if self.checkForStop():
                break

            self.debug(f"Fetching Whoxy batch {page + 1} for {qry}")

        return accum

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_whoxy but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        rec = self.query(eventData, "email")
        myres = list()
        for r in rec:
            if not isinstance(r, dict):
                continue

            h = r.get('domain_name')
            if not h or not isinstance(h, str):
                continue

            h = h.strip().lower()
            if not h or h in myres:
                continue
            myres.append(h)

            # The target's own domain is not an affiliate (compared with the
            # target's names: matches() accepts anything for name targets)
            if h in self.getTarget().getNames():
                self.debug(f"Skipping {h}, it is the target itself")
                continue

            e = SpiderFootEvent("AFFILIATE_INTERNET_NAME", h, self.__name__, event)
            self.notifyListeners(e)

            if self.sf.isDomain(h, self.opts['_internettlds']):
                evt = SpiderFootEvent('AFFILIATE_DOMAIN_NAME', h, self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_whoxy class
