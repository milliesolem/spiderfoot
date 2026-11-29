# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_ipapico
# Purpose:     SpiderFoot plug-in to identify the Geo-location of IP addresses
#              identified by other modules using ipapi.co
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     02/02/2021
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import math
import time

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_ipapico(SpiderFootPlugin):

    meta = {
        'name': "ipapi.co",
        'summary': "Queries ipapi.co to identify geolocation of IP Addresses using ipapi.co API",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Real World"],
        'dataSource': {
            'website': "https://ipapi.co/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://ipapi.co/api/",
                "https://ipapi.co/pricing/"
            ],
            'favIcon': "https://ipapi.co/static/images/favicon.b64f1de785e1.ico",
            'logo': "https://ipapi.co/static/images/favicon.34f0ec468301.png",
            'description': "Powerful & Simple REST API for IP Address Geolocation. "
            "ipapi.co provides a REST API to find the location of an IP address. "
            "The keyless free tier is rate-limited.",
        }
    }

    # Default options
    opts = {
    }

    # Option descriptions
    optdescs = {
    }

    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS"
        ]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return [
            "GEOINFO",
            "PHYSICAL_COORDINATES",
            "RAW_RIR_DATA"
        ]

    def fetch(self, qry):
        # ipapi.co sits behind Cloudflare, which answers browser-like user
        # agents (SpiderFoot's default _useragent is a Firefox string) with an
        # HTTP 403 JavaScript challenge page instead of JSON. A plain client
        # name gets the API (checked 2026-11-29).
        return self.sf.fetchUrl(f"https://ipapi.co/{qry}/json/",
                                timeout=self.opts['_fetchtimeout'],
                                useragent="SpiderFoot")

    @staticmethod
    def retryWait(content):
        """Seconds to wait before retrying, from a 429 body's "wait" field (1-10 s)."""
        try:
            wait = float(json.loads(content).get('wait', 1.0))
        except Exception:
            return 1.0
        if not math.isfinite(wait):
            return 1.0
        return min(max(wait, 1.0), 10.0)

    def query(self, qry):
        res = self.fetch(qry)
        time.sleep(1.5)

        # The free tier answers bursts with HTTP 429 and
        # {"error": true, "reason": "RateLimited", "wait": <seconds>}.
        if res['code'] == "429":
            time.sleep(self.retryWait(res['content']))
            res = self.fetch(qry)
            time.sleep(1.5)

            if res['code'] == "429":
                self.error("You are being rate-limited by ipapi.co (free tier quota reached).")
                self.errorState = True
                return None

        # {"error": true, "reason": "Invalid Key"} for a bad key, or
        # Cloudflare's challenge page when the client is not let through.
        if res['code'] == "403":
            self.error("ipapi.co refused the request (HTTP 403).")
            self.errorState = True
            return None

        if res['content'] is None:
            self.info(f"No ipapi.co data found for {qry}")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict):
            return None

        # Reserved and invalid addresses: {"error": true, "reason": "Reserved IP Address", ...}
        if data.get('error'):
            self.debug(f"ipapi.co could not look up {qry}: {data.get('reason')}")
            return None

        return data

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Don't look up stuff twice
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        data = self.query(eventData)

        if data is None:
            self.info("No results returned from ipapi.co")
            return

        if data.get('country'):
            location = ', '.join(filter(None, [data.get('city'), data.get('region'), data.get('region_code'), data.get('country_name'), data.get('country')]))
            evt = SpiderFootEvent('GEOINFO', location, self.__name__, event)
            self.notifyListeners(evt)

            if data.get('latitude') is not None and data.get('longitude') is not None:
                evt = SpiderFootEvent('PHYSICAL_COORDINATES', f"{data.get('latitude')}, {data.get('longitude')}", self.__name__, event)
                self.notifyListeners(evt)

            evt = SpiderFootEvent('RAW_RIR_DATA', json.dumps(data), self.__name__, event)
            self.notifyListeners(evt)


# End of sfp_ipapico class
