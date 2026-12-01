# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_xrpscan
# Purpose:      SpiderFoot plug-in to look up the balance of XRP Ledger accounts,
#               and the names XRPSCAN knows them by, by querying XRPSCAN.
#
# Created:     2026-12-01
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin
from spiderfoot import cryptocurrency

# 1 XRP is 1,000,000 drops
XRP_DECIMALS = 6


class sfp_xrpscan(SpiderFootPlugin):

    meta = {
        'name': "XRPSCAN",
        'summary': "Queries XRPSCAN to find the balance and known names of identified XRP Ledger accounts.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Public Registries"],
        'dataSource': {
            'website': "https://xrpscan.com/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://docs.xrpscan.com/api-documentation/account/account-info",
                "https://docs.xrpscan.com/api-documentation/account-name/well-known-accounts",
                "https://docs.xrpscan.com/api-documentation/pricing"
            ],
            'favIcon': "https://xrpscan.com/favicon.svg",
            'logo': "https://xrpscan.com/apple-touch-icon.png",
            'description': "XRPSCAN is an explorer and analytics platform for the XRP Ledger.\n"
            "Its public account API returns an account's XRP balance, the account that activated it, "
            "and the names of well-known accounts such as exchanges and token issuers. The free tier "
            "allows 10,000 requests per day without a key; the data is licensed under CC BY-NC-SA 4.0.",
        }
    }

    # Default options
    opts = {
        'pause': 1
    }

    # Option descriptions
    optdescs = {
        'pause': "Number of seconds to wait between each API call."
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
        return ["XRP_ADDRESS"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["XRP_BALANCE", "DESCRIPTION_ABSTRACT"]

    def queryAccount(self, address: str, retry: bool = True):
        res = self.sf.fetchUrl(
            f"https://api.xrpscan.com/api/v1/account/{urllib.parse.quote(address, safe='')}",
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
            headers={'Accept': 'application/json'}
        )

        time.sleep(self.opts['pause'])

        if res['code'] == '429':
            if retry:
                self.debug(f"XRPSCAN throttled the request for {address}, retrying")
                time.sleep(max(float(self.opts['pause']), 1))
                return self.queryAccount(address, retry=False)
            self.error("You are being rate-limited by XRPSCAN")
            self.errorState = True
            return None

        if res['code'] in ['401', '403'] or str(res['code']).startswith('5'):
            self.error(f"Unexpected HTTP response code {res['code']} from XRPSCAN")
            self.errorState = True
            return None

        if res['code'] != '200':
            # 404 "Invalid address" (text/html) for anything it does not take as an address
            self.info(f"No XRPSCAN data found for {address} (HTTP {res['code']})")
            return None

        try:
            data = json.loads(res['content'] or '')
        except Exception as e:
            self.debug(f"Error processing JSON response from XRPSCAN: {e}")
            return None

        if not isinstance(data, dict):
            self.debug(f"Unexpected XRPSCAN response for {address}")
            return None

        # An account that was never funded: HTTP 200 with
        # {"error":{"error":"actNotFound",...,"error_message":"Account not found."},...}
        if data.get('error'):
            self.info(f"No XRP Ledger account for {address} (never funded)")
            return None

        return data

    @staticmethod
    def describeName(info):
        """Describe an XRPSCAN account name: "Binance (binance.com, verified)"."""
        if not isinstance(info, dict) or not isinstance(info.get('name'), str) or not info['name'].strip():
            return None
        details = []
        if isinstance(info.get('domain'), str) and info['domain'].strip():
            details.append(info['domain'].strip())
        if info.get('verified') is True:
            details.append("verified")
        name = info['name'].strip()
        return f"{name} ({', '.join(details)})" if details else name

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if not cryptocurrency.validate('XRP_ADDRESS', eventData):
            self.debug(f"Skipping {eventData}, not a valid XRP address")
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        data = self.queryAccount(eventData)
        if data is None:
            return

        if data.get('Account') != eventData:
            self.debug(f"XRPSCAN answered for another account than {eventData}")
            return

        # "Balance" is a string of drops, as rippled's account_info writes it
        balance = data.get('Balance')
        if not isinstance(balance, str) or not balance.isascii() or not balance.isdigit():
            self.debug(f"XRPSCAN returned a non-numeric balance for {eventData}: {balance}")
            return

        evt = SpiderFootEvent("XRP_BALANCE", f"{cryptocurrency.format_amount(balance, XRP_DECIMALS)} XRP",
                              self.__name__, event)
        self.notifyListeners(evt)

        # Exchanges, issuers and other well-known accounts, and the one that
        # funded this account (often an exchange's withdrawal wallet). The
        # parent's address is left out, so that it is not looked up in turn.
        name = self.describeName(data.get('accountName'))
        if name:
            evt = SpiderFootEvent("DESCRIPTION_ABSTRACT", f"XRPSCAN account name: {name}", self.__name__, event)
            self.notifyListeners(evt)

        parent = self.describeName(data.get('parentName'))
        if parent:
            evt = SpiderFootEvent("DESCRIPTION_ABSTRACT", f"XRP account activated by {parent}", self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_xrpscan class
