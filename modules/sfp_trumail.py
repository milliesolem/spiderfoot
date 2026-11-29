# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_trumail
# Purpose:      Spiderfoot plugin to check if an email is disposable and
#               deliverable using the Emailable API (formerly Trumail).
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     2020-10-02
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_trumail(SpiderFootPlugin):

    meta = {
        'name': "Emailable (formerly Trumail)",
        'summary': "Check whether an email is disposable or deliverable using the Emailable API, which replaced Trumail.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://emailable.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://emailable.com/docs/api/emails/",
                "https://emailable.com/docs/api/authentication/",
                "https://emailable.com/docs/api/status-codes/",
                "https://emailable.com/trumail"
            ],
            'apiKeyInstructions': [
                "Visit https://app.emailable.com/signup",
                "Register a free account (it includes free verification credits)",
                "Open the API page of the Emailable dashboard",
                "Create a Secret API key and copy it"
            ],
            'favIcon': "https://emailable.com/favicon.ico",
            'logo': "https://emailable.com/favicon.ico",
            'description': "Emailable is an email verification service. "
            "Trumail, the free email verification API this module originally used, joined Emailable "
            "and its API now only refers callers to the Emailable API. "
            "Each verification reports whether the address is deliverable and whether it is hosted "
            "on a disposable or temporary email service.",
        }
    }

    opts = {
        'api_key': '',
    }

    optdescs = {
        'api_key': "Emailable API key.",
    }

    results = None
    errorState = False

    # HTTP 249 means "still verifying, ask again"
    retries = 2
    retryInterval = 3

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
            "EMAILADDR_DELIVERABLE",
            "EMAILADDR_UNDELIVERABLE",
            "RAW_RIR_DATA"
        ]

    def queryEmailAddr(self, qry):
        params = urllib.parse.urlencode({'email': qry})
        headers = {
            'Accept': "application/json",
            'Authorization': f"Bearer {self.opts['api_key']}"
        }

        for attempt in range(self.retries + 1):
            if attempt:
                time.sleep(self.retryInterval)

            res = self.sf.fetchUrl(
                f"https://api.emailable.com/v1/verify?{params}",
                headers=headers,
                timeout=max(int(self.opts['_fetchtimeout']), 15),
                useragent="SpiderFoot"
            )

            if res['code'] != '249':
                break
        else:
            self.info(f"Emailable is still verifying {qry}, giving up")
            return None

        try:
            data = json.loads(res['content']) if res['content'] else None
        except Exception as e:
            data = None
            if res['code'] == '200':
                self.error(f"Error processing JSON response from Emailable: {e}")
                return None

        message = data.get('message') if isinstance(data, dict) else None

        if res['code'] in ['401', '403']:
            self.error(f"Emailable rejected the API key: {message or res['code']}")
            self.errorState = True
            return None

        if res['code'] == '402':
            self.error("Your Emailable account has run out of credits")
            self.errorState = True
            return None

        if res['code'] == '429':
            self.error("You are being rate-limited by Emailable")
            return None

        if res['code'] != '200':
            self.error(f"Unexpected HTTP response code {res['code']} from Emailable: {message}")
            return None

        if not isinstance(data, dict):
            self.info(f"No Emailable info found for {qry}")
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

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_trumail but did not set an Emailable API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        data = self.queryEmailAddr(eventData)

        if data is None:
            return

        findings = list()

        if data.get('disposable'):
            findings.append("EMAILADDR_DISPOSABLE")

        # state is one of deliverable, undeliverable, risky or unknown
        if data.get('state') == 'deliverable':
            findings.append("EMAILADDR_DELIVERABLE")
        elif data.get('state') == 'undeliverable':
            findings.append("EMAILADDR_UNDELIVERABLE")

        if not findings:
            return

        evt = SpiderFootEvent("RAW_RIR_DATA", json.dumps(data), self.__name__, event)
        self.notifyListeners(evt)

        for evttype in findings:
            evt = SpiderFootEvent(evttype, eventData, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_trumail class
