# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_bitcoinabuse
# Purpose:      Check bitcoin addresses against the Chainabuse (formerly
#               BitcoinAbuse) database of reported scam addresses.
#
# Author:      Leo Trubach <leotrubach@gmail.com>
#
# Created:     2020-09-01
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import base64
import json
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_bitcoinabuse(SpiderFootPlugin):
    meta = {
        "name": "Chainabuse (formerly BitcoinAbuse)",
        "summary": "Check Bitcoin addresses against the Chainabuse (formerly BitcoinAbuse) database of reported scam addresses.",
        'flags': ["apikey"],
        "useCases": ["Passive", "Investigate"],
        "categories": ["Reputation Systems"],
        "dataSource": {
            "website": "https://chainabuse.com/",
            "model": "FREE_AUTH_LIMITED",
            "references": [
                "https://docs.chainabuse.com/docs/get-reports-parameters",
                "https://docs.chainabuse.com/reference/reports-1",
                "https://docs.chainabuse.com/docs/getting-started-2-1",
            ],
            "apiKeyInstructions": [
                "Visit https://chainabuse.com/ and sign up for a free account",
                "Open your profile (top right of the navigation bar) and click 'View Profile'",
                "Go to 'Settings' and then 'API key'",
                "Generate an API key; the free key allows 10 calls per month",
            ],
            "favIcon": "https://chainabuse.com/images/favicon/favicon-32x32.png",
            "logo": "https://chainabuse.com/logos/svg/ca_logo_full_light.svg",
            "description": "Chainabuse, operated by TRM Labs, is a public reporting platform for "
            "malicious crypto activity. BitcoinAbuse.com, the public database of bitcoin "
            "addresses used by scammers, hackers and criminals, joined Chainabuse in 2023 "
            "and its reports are now served from there.",
        },
    }
    opts = {
        "api_key": "",
    }
    optdescs = {
        "api_key": "Chainabuse API key (BitcoinAbuse API tokens no longer work).",
    }
    results = None
    errorState = False

    def setup(self, sfc, userOpts=None):
        self.sf = sfc
        self.errorState = False
        self.results = self.tempStorage()

        if userOpts:
            self.opts.update(userOpts)

    def watchedEvents(self):
        return ["BITCOIN_ADDRESS"]

    def producedEvents(self):
        return [
            "MALICIOUS_BITCOIN_ADDRESS",
            "RAW_RIR_DATA",
        ]

    def queryAddress(self, address: str):
        params = {
            "address": address,
            "chain": "BTC",
            "perPage": 50,
        }

        # Basic authentication, with the API key as both username and password
        token = base64.b64encode(f"{self.opts['api_key']}:{self.opts['api_key']}".encode('utf-8')).decode('utf-8')

        res = self.sf.fetchUrl(
            f"https://api.chainabuse.com/v0/reports?{urllib.parse.urlencode(params)}",
            timeout=self.opts["_fetchtimeout"],
            useragent=self.opts['_useragent'],
            headers={
                "Accept": "application/json",
                "Authorization": f"Basic {token}",
            }
        )

        return self.parseApiResponse(res)

    def parseApiResponse(self, res: dict):
        if not res:
            self.error("No response from Chainabuse.")
            return None

        if res['code'] == '404':
            self.debug("No results for query")
            return None

        if res['code'] in ["401", "403"]:
            self.error("Invalid Chainabuse API key.")
            self.errorState = True
            return None

        if res['code'] == '429':
            self.error("You have exceeded your Chainabuse API quota")
            self.errorState = True
            return None

        if res['code'] in ['500', '502', '503']:
            self.error("Chainabuse service unavailable")
            self.errorState = True
            return None

        # 400 {"reason": ...} is about this one request (e.g. an address it
        # does not accept), not about the key, so carry on with the next one
        if res['code'] == '400':
            self.error(f"Chainabuse rejected the request (HTTP 400): {res.get('content')}")
            return None

        # Catch all other non-200 status codes, and presume something went wrong
        if res['code'] != '200':
            self.error(f"Failed to retrieve content from Chainabuse (HTTP {res['code']})")
            self.errorState = True
            return None

        if res['content'] is None:
            return None

        try:
            return json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response from Chainabuse: {e}")

        return None

    def handleEvent(self, event):
        if self.errorState:
            return

        eventName = event.eventType

        self.debug(f"Received event, {eventName}, from {event.module}")

        if self.opts["api_key"] == "":
            self.error(f"You enabled {self.__class__.__name__} but did not set an API key!")
            self.errorState = True
            return

        eventData = event.data

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName != "BITCOIN_ADDRESS":
            return

        rec = self.queryAddress(eventData)

        if not isinstance(rec, dict):
            return

        reports = rec.get("reports")
        if not isinstance(reports, list):
            return

        # The address filter matches every report that lists the address;
        # keep only the ones that really accuse this address.
        matched = list()
        for report in reports:
            if not isinstance(report, dict):
                continue
            for addr in report.get('addresses') or []:
                if not isinstance(addr, dict):
                    continue
                if str(addr.get('address') or '').lower() == eventData.lower():
                    matched.append(report)
                    break

        if not matched:
            self.debug(f"No Chainabuse reports for {eventData}")
            return

        # One call returns at most perPage (50) reports; "count" is the total.
        # Trust it when every report on the page is about this address.
        total = len(matched)
        count = rec.get('count')
        if isinstance(count, (int, float)) and not isinstance(count, bool) \
                and len(matched) == len(reports) and count > total:
            total = int(count)

        categories = sorted({r.get('scamCategory') for r in matched if r.get('scamCategory')})
        detail = f"{total} report(s)"
        if categories:
            detail += f": {', '.join(categories)}"

        url = f"https://chainabuse.com/address/{urllib.parse.quote(eventData, safe='')}?chain=BTC"
        evt = SpiderFootEvent(
            "MALICIOUS_BITCOIN_ADDRESS",
            f"Chainabuse [{eventData}] {detail}\n<SFURL>{url}</SFURL>",
            self.__name__,
            event
        )
        self.notifyListeners(evt)

        rirevt = SpiderFootEvent(
            "RAW_RIR_DATA", json.dumps(rec), self.__name__, event
        )
        self.notifyListeners(rirevt)

# End of sfp_bitcoinabuse class
