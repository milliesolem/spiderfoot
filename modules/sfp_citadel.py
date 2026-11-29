# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_citadel
# Purpose:     SpiderFoot plug-in to search Leak-Lookup using their API,
#              for potential data breaches.
#
# Author:      sn <citadel.pw@protonmail.com>
#
# Created:     15/08/2017
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_citadel(SpiderFootPlugin):

    meta = {
        'name': "Leak-Lookup",
        'summary': "Searches Leak-Lookup.com's database of breaches.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Leaks, Dumps and Breaches"],
        'dataSource': {
            'website': "https://leak-lookup.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://leak-lookup.com/docs/search",
                "https://leak-lookup.com/breaches"
            ],
            'apiKeyInstructions': [
                "Visit https://leak-lookup.com/account/register",
                "Register an account",
                "Login to your account",
                "Visit https://leak-lookup.com/api",
                "Your free public API key (10 requests per day) is listed there"
            ],
            'favIcon': "https://leak-lookup.com/favicon.png",
            'logo': "https://leak-lookup.com/favicon.png",
            'description': "Leak-Lookup allows you to search across thousands of data breaches "
            "to stay on top of credentials that may have been compromised in the wild.\n"
            "The creators came together when they realized they had a vast trove of data "
            "that could be of great value to pen-testers seeking weaknesses in client passwords "
            "and those concerned about which of their credentials have been leaked into the wild.\n"
            "Always looking forward, Leak-Lookup invests all of its profits back into securing the "
            "latest data breaches and leaks / dumps as they become available, ensuring that "
            "as well as historical data, Leak-Lookup becomes a field leader in credential monitoring.",
        }
    }

    # Default options
    opts = {
        "api_key": "",
        "timeout": 60
    }
    optdescs = {
        "api_key": "Leak-Lookup API key. Every account has a free public key, limited to 10 requests per day.",
        "timeout": "Custom timeout due to heavy traffic at times."
    }

    # Errors after which no further query can succeed
    # https://leak-lookup.com/docs/search#errors
    FATAL_ERRORS = ["MISSING API KEY", "INVALID API KEY", "INACTIVE API KEY", "REQUEST LIMIT REACHED"]

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.__dataSource__ = "Leak-Lookup.com"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['EMAILADDR']

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["EMAILADDR_COMPROMISED"]

    # Query email address
    # https://leak-lookup.com/docs/search
    def queryEmail(self, email, retry=True):
        params = {
            'query': email.encode('raw_unicode_escape').decode("ascii", errors='replace'),
            'type': 'email_address',
            'key': self.opts['api_key']
        }

        res = self.sf.fetchUrl("https://leak-lookup.com/api/search",
                               postData=urllib.parse.urlencode(params),
                               timeout=self.opts['timeout'],
                               useragent=self.opts['_useragent'])

        if res['content'] is None:
            self.debug('No response from Leak-Lookup.com')
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            data = None

        rate_limited = res['code'] == "429"
        if isinstance(data, dict) and data.get('error') == 'true':
            rate_limited = rate_limited or "RATE LIMIT REACHED" in str(data.get('message'))

        # Searches are limited to 5 per minute
        if rate_limited:
            if not retry:
                self.error("Leak-Lookup.com rate limit reached, skipping " + email)
                return None
            time.sleep(60)
            return self.queryEmail(email, retry=False)

        if not isinstance(data, dict):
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

        if not self.opts['api_key']:
            self.error("You enabled sfp_citadel but did not set an API key!")
            self.errorState = True
            return

        # Don't look up stuff twice
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        data = self.queryEmail(eventData)

        if data is None:
            return

        error = data.get('error')
        message = data.get('message')

        if error == 'true':
            self.error(f"Error encountered processing {eventData}: {message}")
            if any(fatal in str(message) for fatal in self.FATAL_ERRORS):
                self.errorState = True
            return

        if not message or not isinstance(message, dict):
            return

        for site in message:
            self.info(f"Found Leak-Lookup entry for {eventData}: {site}")
            evt = SpiderFootEvent("EMAILADDR_COMPROMISED", f"{eventData} [{site}]", self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_citadel class
