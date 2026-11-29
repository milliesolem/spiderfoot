# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_greynoise_community
# Purpose:      Query GreyNoise's Community API
#
# Author:       Brad Chiappetta, GreyNoise
# Updated By:   Brad Chiappetta, GreyNoise
#
# Created:      31-Aug-2022
# Updated:      29-Nov-2026
# Copyright:    (c) Steve Micallef
# Licence:      MIT
# -------------------------------------------------------------------------------

import json
import time
from datetime import datetime, timezone

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_greynoise_community(SpiderFootPlugin):

    meta = {
        "name": "GreyNoise Community",
        "summary": "Obtain IP enrichment data from GreyNoise Community API",
        "flags": ["apikey-optional"],
        "useCases": ["Investigate", "Passive"],
        "categories": ["Reputation Systems"],
        "dataSource": {
            "website": "https://greynoise.io/",
            "model": "FREE_NOAUTH_LIMITED",
            "references": [
                "https://docs.greynoise.io/reference/getcommunityip",
                "https://docs.greynoise.io/docs/using-the-greynoise-community-api",
            ],
            "apiKeyInstructions": [
                "An API key is optional: without one the Community API allows a handful of lookups per day",
                "Visit https://viz.greynoise.io/signup",
                "Sign up for a free account with a business email (free mail accounts get no API key)",
                "Navigate to https://viz.greynoise.io/account/api-key",
                "The API key is listed under 'API Key'; free accounts get 50 lookups per week",
            ],
            "favIcon": "https://viz.greynoise.io/favicon.ico",
            "logo": "https://viz.greynoise.io/_nuxt/img/greynoise-logo.dccd59d.png",
            "description": "At GreyNoise, we collect and analyze untargeted, widespread, "
            "and opportunistic scan and attack activity that reaches every server directly connected to the Internet. "
            "Mass scanners (such as Shodan and Censys), search engines, bots, worms, "
            "and crawlers generate logs and events omnidirectionally on every IP address in the IPv4 space. "
            "GreyNoise gives you the ability to filter this useless noise out.",
        },
    }

    # Default options
    opts = {
        "api_key": "",
        "age_limit_days": 30,
    }

    # Option descriptions
    optdescs = {
        "api_key": "Optional GreyNoise Community API key. Raises the lookup quota.",
        "age_limit_days": "Ignore any records older than this many days. 0 = unlimited.",
    }

    # Only these GreyNoise classifications describe hostile activity.
    MALICIOUS_CLASSIFICATIONS = ["malicious", "suspicious"]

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
        return ["IP_ADDRESS", "AFFILIATE_IPADDR"]

    # What events this module produces
    def producedEvents(self):
        return [
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
            "COMPANY_NAME",
            "RAW_RIR_DATA",
        ]

    def queryIP(self, qry):
        """Look up an IP address with the GreyNoise Community API.

        Args:
            qry (str): IPv4 address

        Returns:
            dict: API response, or None
        """
        headers = {"Accept": "application/json"}
        if self.opts["api_key"]:
            headers["key"] = self.opts["api_key"]

        self.debug(f"Querying GreyNoise Community API for IP: {qry}")

        res = self.sf.fetchUrl(
            f"https://api.greynoise.io/v3/community/{qry}",
            timeout=self.opts["_fetchtimeout"],
            useragent="greynoise-spiderfoot-community-v1.3.0",
            headers=headers,
        )

        return self.parseApiResponse(res)

    def parseApiResponse(self, res: dict):
        if not res:
            self.error("No response from GreyNoise.")
            return None

        # 404: "IP not observed scanning the internet or contained in RIOT data set."
        if res['code'] == "404":
            self.debug("IP not observed by GreyNoise.")
            return None

        if res['code'] == "400":
            self.debug("GreyNoise rejected the request: not a valid routable IPv4 address.")
            return None

        if res['code'] == "401":
            self.error("GreyNoise API key seems to have been rejected.")
            self.errorState = True
            return None

        if res['code'] == "429":
            self.error("You have exceeded your GreyNoise Community API lookup limit.")
            self.errorState = True
            return None

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from GreyNoise.")
            return None

        if not res['content']:
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from GreyNoise: {e}")
            return None

        if not isinstance(data, dict):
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

        if eventName == "IP_ADDRESS":
            evtType = "MALICIOUS_IPADDR"
        elif eventName == "AFFILIATE_IPADDR":
            evtType = "MALICIOUS_AFFILIATE_IPADDR"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        ret = self.queryIP(eventData)

        if not ret:
            return

        if not ret.get("noise"):
            self.debug(f"{eventData} has not been observed scanning the internet.")
            return

        lastseen = ret.get("last_seen") or "1970-01-01"
        try:
            lastseen_ts = int(datetime.strptime(lastseen[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())
        except ValueError:
            lastseen_ts = 0
        age_limit_ts = int(time.time()) - (86400 * self.opts["age_limit_days"])
        if self.opts["age_limit_days"] > 0 and lastseen_ts < age_limit_ts:
            self.debug("Record found but too old, skipping.")
            return

        e = SpiderFootEvent("RAW_RIR_DATA", json.dumps(ret), self.__name__, event)
        self.notifyListeners(e)

        name = ret.get("name")
        if name and name != "unknown":
            e = SpiderFootEvent("COMPANY_NAME", name, self.__name__, event)
            self.notifyListeners(e)

        classification = ret.get("classification")
        if classification not in self.MALICIOUS_CLASSIFICATIONS:
            self.debug(f"GreyNoise classifies {eventData} as {classification}, not reporting it as malicious.")
            return

        ip = ret.get("ip") or eventData
        descr = (
            f"GreyNoise - Mass-Scanning IP Detected [{eventData}]\n"
            f" - Classification: {classification}\n"
            f"<SFURL>https://viz.greynoise.io/ip/{ip}</SFURL>"
        )
        e = SpiderFootEvent(evtType, descr, self.__name__, event)
        self.notifyListeners(e)

# End of sfp_greynoise_community class
