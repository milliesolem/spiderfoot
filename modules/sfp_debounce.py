# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_debounce
# Purpose:      Spiderfoot plugin to check if an email is
#               disposable using Debounce API.
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     2020-10-01
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_debounce(SpiderFootPlugin):

    meta = {
        'name': "Debounce",
        'summary': "Check whether an email is disposable",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://debounce.com/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://debounce.com/free-disposable-check-api/"
            ],
            'favIcon': "https://www.google.com/s2/favicons?domain=https://debounce.com/",
            'logo': "https://www.google.com/s2/favicons?domain=https://debounce.com/",
            'description': "DeBounce provides a free & powerful API endpoint for checking "
            "a domain or email address against a realtime up-to-date list of disposable domains. "
            "CORS is enabled for all originating domains, "
            "so you can call the API directly from your client-side code.",
        }
    }

    opts = {
    }

    optdescs = {
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "EMAILADDR"
        ]

    def producedEvents(self):
        return [
            "EMAILADDR_DISPOSABLE",
            "RAW_RIR_DATA"
        ]

    # https://debounce.com/free-disposable-check-api/
    def queryEmailAddr(self, qry):
        params = urllib.parse.urlencode({'email': qry})
        res = self.sf.fetchUrl(
            f"https://disposable.debounce.io/?{params}",
            timeout=self.opts['_fetchtimeout'],
            useragent="SpiderFoot"
        )

        if not res or res['content'] is None:
            self.info(f"No Debounce info found for {qry}")
            return None

        if res['code'] != '200':
            self.error(f"Unexpected reply from Debounce: {res['code']}")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from Debounce: {e}")
            return None

        if not isinstance(data, dict):
            return None

        # Invalid input is answered with HTTP 200 and an error object:
        # {"debounce":{"error":"A valid email or domain is required"},"success":"0"}
        if isinstance(data.get('debounce'), dict) and data['debounce'].get('error'):
            self.debug(f"Debounce rejected {qry}: {data['debounce']['error']}")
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

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        data = self.queryEmailAddr(eventData)

        if data is None:
            return

        # The API returns the flag as a string: {"disposable":"true"}
        isDisposable = str(data.get('disposable')).lower()

        if isDisposable == "true":
            evt = SpiderFootEvent("RAW_RIR_DATA", str(data), self.__name__, event)
            self.notifyListeners(evt)

            evt = SpiderFootEvent("EMAILADDR_DISPOSABLE", eventData, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_debounce class
