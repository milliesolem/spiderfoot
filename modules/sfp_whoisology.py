# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_whoisology
# Purpose:      Query whoisology.com using their API.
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


class sfp_whoisology(SpiderFootPlugin):

    meta = {
        'name': "Whoisology",
        'summary': "Reverse Whois lookups using Whoisology.com.",
        'flags': ["apikey"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://whoisology.com/",
            'model': "COMMERCIAL_ONLY",
            'references': [
                "https://whoisology.com/pricing",
                "https://whoisology.com/whois-database-download",
                "https://whoisology.com/tutorial"
            ],
            'apiKeyInstructions': [
                "Visit https://whoisology.com/pricing",
                "Register an account on a plan that includes API credits",
                "Navigate to https://whoisology.com/account",
                "Click on API Access to view the API Key"
            ],
            'favIcon': "https://whoisology.com/img/w-logo.png",
            'logo': "https://whoisology.com/assets/images/il1.gif",
            'description': "Whoisology is a domain name ownership archive with literally billions of searchable and cross referenced domain name whois records.\n"
            "Our main focus is reverse whois which is used for cyber crime investigation / InfoSec, "
            "corporate intelligence, legal research, business development, and for good ol' fashioned poking around.",
        }
    }

    # Default options
    opts = {
        "api_key": ""
    }

    # Option descriptions
    optdescs = {
        "api_key": "Whoisology.com API key.",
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

    # Search Whoisology
    def query(self, qry, querytype):
        params = urllib.parse.urlencode({
            'auth': self.opts['api_key'],
            'request': 'flat',
            'field': querytype,
            'value': qry,
            'level': 'Registrant|Admin|Tec|Billing|Other',
        })

        res = self.sf.fetchUrl(f"https://whoisology.com/api?{params}",
                               timeout=self.opts['_fetchtimeout'],
                               useragent="SpiderFoot")

        if res['code'] in ["400", "401", "402", "403", "429", "500"]:
            self.error("Whoisology API key seems to have been rejected or you have exceeded usage limits.")
            self.errorState = True
            return None

        if not res['content']:
            self.info(f"No Whoisology info found for {qry}")
            return None

        try:
            info = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from Whoisology: {e}")
            return None

        if not isinstance(info, dict):
            self.error("Unexpected response from Whoisology.")
            return None

        domains = info.get("domains")

        if domains is None:
            self.error("Error querying Whoisology: " + str(info.get("status_reason", "Unknown")))
            return None

        if not isinstance(domains, list) or len(domains) == 0:
            self.debug(f"No data found in Whoisology for {qry}")
            return None

        return domains

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_whoisology but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        rec = self.query(eventData, "email")
        if not rec:
            return

        myres = list()
        for r in rec:
            if isinstance(r, dict):
                h = r.get('domain_name')
            else:
                h = r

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

# End of sfp_whoisology class
