# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_bitcoinwhoswho
# Purpose:      Bitcoin Who's Who database lookup module
#
# Author:      Leo Trubach <leotrubach@gmail.com>
#
# Created:     2020-09-09
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_bitcoinwhoswho(SpiderFootPlugin):
    meta = {
        'name': "Bitcoin Who's Who",
        'summary': "Check for Bitcoin addresses against the Bitcoin Who's Who database of suspect/malicious addresses.",
        'flags': ["apikey"],
        'useCases': ["Passive", "Investigate"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://www.bitcoinwhoswho.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://www.bitcoinwhoswho.com/api"
            ],
            'apiKeyInstructions': [
                "Visit https://www.bitcoinwhoswho.com/signup",
                "Register a free account with a corporate email address (other addresses are refused)",
                "Verify your email and sign into your account",
                "Visit https://www.bitcoinwhoswho.com/api/register (or Settings > API Key) and request an API Key",
                "Wait up to 48 hours, you'll receive it to your email",
                "Free API keys are limited to 1 call per day; email api@bitcoinwhoswho.com for more"
            ],
            'favIcon': "https://www.bitcoinwhoswho.com/public/images/ico/favicon.ico",
            'logo': "https://www.bitcoinwhoswho.com/public/images/logo2.png",
            'description': (
                "Bitcoin Who's Who is dedicated to profiling the extraordinary members of the bitcoin "
                "ecosystem. Our goal is to help you verify a bitcoin address owner and avoid a bitcoin "
                "scam or fraud."
            ),
        }
    }

    opts = {
        'api_key': '',
    }

    optdescs = {
        "api_key": "Bitcoin Who's Who API Key."
    }

    results = None

    errorState = False

    def setup(self, sfc, userOpts=None):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        if userOpts:
            self.opts.update(userOpts)

    def watchedEvents(self):
        return ["BITCOIN_ADDRESS"]

    def producedEvents(self):
        return ["MALICIOUS_BITCOIN_ADDRESS", "RAW_RIR_DATA"]

    def query(self, qry):
        qs = urllib.parse.urlencode({"address": qry})
        key = urllib.parse.quote(self.opts['api_key'], safe='')
        res = self.sf.fetchUrl(
            f"https://www.bitcoinwhoswho.com/api/scam/{key}?{qs}",
            timeout=self.opts["_fetchtimeout"],
            useragent=self.opts['_useragent'],
        )

        if res['code'] in ['401', '403', '429']:
            self.error(f"{self.meta['name']} refused the request (HTTP {res['code']}), check the API key and its daily quota")
            self.errorState = True
            return None

        if res['code'] != '200':
            self.info(f"No {self.meta['name']} info found for {qry} (HTTP {res['code']})")
            return None

        # An unknown API key is redirected to the home page rather than refused
        realurl = res.get('realurl') or ''
        if '/api/' not in realurl:
            self.error(f"{self.meta['name']} redirected the API request to {realurl}, the API key is invalid")
            self.errorState = True
            return None

        if not res["content"]:
            self.info(f"No {self.meta['name']} info found for {qry}")
            return None

        try:
            return json.loads(res["content"])
        except Exception as e:
            self.error(f"Error processing JSON response from {self.meta['name']}: {e}")

        return None

    def emit(self, etype, data, pevent, notify=True):
        evt = SpiderFootEvent(etype, data, self.__name__, pevent)
        if notify:
            self.notifyListeners(evt)
        return evt

    def generate_events(self, data, pevent):
        if not isinstance(data, dict):
            return False

        scams = data.get("scams")
        if not isinstance(scams, list) or not scams:
            return False

        url = f"https://www.bitcoinwhoswho.com/address/{urllib.parse.quote(pevent.data, safe='')}"
        self.emit(
            "MALICIOUS_BITCOIN_ADDRESS",
            f"Bitcoin Who's Who [{pevent.data}] {len(scams)} scam report(s)\n<SFURL>{url}</SFURL>",
            pevent
        )
        return True

    def handleEvent(self, event):
        if self.errorState:
            return

        self.debug(f"Received event, {event.eventType}, from {event.module}")

        if self.opts["api_key"] == "":
            self.error(f"You enabled {self.__class__.__name__} but did not set an API key!")
            self.errorState = True
            return

        if event.data in self.results:
            self.debug(f"Skipping {event.data}, already checked.")
            return
        self.results[event.data] = True

        if event.eventType == "BITCOIN_ADDRESS":
            data = self.query(event.data)
            r = self.generate_events(data, event)

            if r:
                self.emit("RAW_RIR_DATA", json.dumps(data), event)

# End of sfp_bitcoinwhoswho class
