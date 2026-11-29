# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_ipstack
# Purpose:      SpiderFoot plug-in to identify the Geo-location of IP addresses
#               identified by other modules using ipstack.com.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     20/08/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_ipstack(SpiderFootPlugin):

    meta = {
        'name': "ipstack",
        'summary': "Identifies the physical location of IP addresses identified using ipstack.com.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Real World"],
        'dataSource': {
            'website': "https://ipstack.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://docs.apilayer.com/ipstack/docs/getting-started",
                "https://docs.apilayer.com/ipstack/docs/quickstart-guide"
            ],
            'apiKeyInstructions': [
                "Visit https://dashboard.ipstack.com/signup/free",
                "Register a free account",
                "Log in at https://dashboard.ipstack.com/",
                "The API key is listed under 'Your API Access Key'"
            ],
            'favIcon': "https://ipstack.com/wp-content/uploads/2025/10/ipstack_ico.png",
            'logo': "https://ipstack.com/wp-content/uploads/2025/08/ipstack-logo-new.png",
            'description': "Locate and identify website visitors by IP address.\n"
            "ipstack offers one of the leading IP to geolocation APIS "
            "and global IP database services worldwide.",
        }
    }

    # Default options
    opts = {
        "api_key": ""
    }
    optdescs = {
        "api_key": "Ipstack.com API key."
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
        return ['IP_ADDRESS', 'IPV6_ADDRESS']

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["GEOINFO", "PHYSICAL_COORDINATES"]

    # https://docs.apilayer.com/ipstack/docs/getting-started (error codes)
    # Codes after which no further request can succeed with this key.
    fatal_errors = {
        101: "invalid or missing API key",
        102: "inactive or blocked account",
        104: "monthly request allowance used up",
        105: "function not included in your subscription",
    }

    def query(self, qry):
        # All plans, the free one included, support HTTPS.
        res = self.sf.fetchUrl(f"https://api.ipstack.com/{qry}?access_key={self.opts['api_key']}",
                               timeout=self.opts['_fetchtimeout'], useragent=self.opts['_useragent'])

        if res['code'] == "429":
            self.error("You are being rate-limited by ipstack.com.")
            self.errorState = True
            return None

        if res['content'] is None:
            self.info(f"No GeoIP info found for {qry}")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict):
            return None

        # Errors come back as {"success": false, "error": {"code": .., "type": .., "info": ..}}
        if data.get('success') is False:
            error = data.get('error') or {}
            code = error.get('code')
            if code in self.fatal_errors:
                self.error(f"ipstack.com error {code} ({error.get('type')}): {self.fatal_errors[code]}.")
                self.errorState = True
            else:
                self.debug(f"ipstack.com could not look up {qry}: {error.get('type')} {error.get('info')}")
            return None

        return data

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_ipstack but did not set an API key!")
            self.errorState = True
            return

        # Don't look up stuff twice
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        hostip = self.query(eventData)
        if not hostip:
            return

        # Unknown addresses come back with every location field null
        if not hostip.get('country_name'):
            self.info(f"No GeoIP info found for {eventData}")
            return

        geoinfo = ', '.join(filter(None, [hostip.get('city'), hostip.get('region_name'), hostip.get('country_name')]))
        self.info(f"Found GeoIP for {eventData}: {geoinfo}")
        evt = SpiderFootEvent("GEOINFO", geoinfo, self.__name__, event)
        self.notifyListeners(evt)

        if hostip.get('latitude') is not None and hostip.get('longitude') is not None:
            evt = SpiderFootEvent("PHYSICAL_COORDINATES", f"{hostip['latitude']}, {hostip['longitude']}", self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_ipstack class
