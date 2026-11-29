# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_etherscan
# Purpose:      SpiderFoot plug-in to look up a ethereum wallet's balance by
#               querying etherscan.io.
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     26/01/2021
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse
from decimal import Decimal, InvalidOperation

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_etherscan(SpiderFootPlugin):

    meta = {
        'name': "Etherscan",
        'summary': "Queries etherscan.io to find the balance of identified ethereum wallet addresses.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Public Registries"],
        'dataSource': {
            'website': "https://etherscan.io",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://docs.etherscan.io/api-reference/endpoint/balance",
                "https://docs.etherscan.io/set-up-your-api-key",
                "https://docs.etherscan.io/rate-limits"
            ],
            'apiKeyInstructions': [
                "Visit https://etherscan.io/register",
                "Register a free account",
                "Open your API dashboard at https://etherscan.io/apidashboard",
                "Select Add to create a new API key and copy it",
                "The same key works for every chain of the Etherscan V2 API",
            ],
            'favIcon': "https://etherscan.io/images/favicon3.ico",
            'logo': "https://etherscan.io/images/brandassets/etherscan-logo-circle.png",
            'description': "Etherscan allows you to explore and search the Ethereum blockchain "
            "for transactions, addresses, tokens, prices and other activities taking place on Ethereum (ETH). "
            "The free API tier allows 3 calls per second and 100,000 calls per day.",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'pause': 1
    }

    # Option descriptions
    optdescs = {
        'api_key': "API Key for etherscan.io",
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
        return [
            "ETHEREUM_ADDRESS"
        ]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return [
            "ETHEREUM_BALANCE",
            "RAW_RIR_DATA"
        ]

    @staticmethod
    def formatBalance(wei) -> str:
        """Express a balance in wei as ETH without float rounding or exponent notation.

        Args:
            wei (str): balance in wei

        Returns:
            str: balance in ETH, e.g. "172774.397764084972158218" or "0.0"
        """
        eth = f"{Decimal(wei) / Decimal(10 ** 18):.18f}".rstrip('0')
        if eth.endswith('.'):
            eth += '0'
        return eth

    def query(self, qry, retry=True):
        # Etherscan API V2: one endpoint for every EVM chain, chainid 1 is Ethereum mainnet.
        params = {
            'chainid': '1',
            'module': 'account',
            'action': 'balance',
            'address': qry,
            'tag': 'latest',
            'apikey': self.opts['api_key']
        }
        res = self.sf.fetchUrl(
            f"https://api.etherscan.io/v2/api?{urllib.parse.urlencode(params)}",
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent']
        )

        time.sleep(self.opts['pause'])

        if res['code'] != '200':
            self.error(f"Unexpected HTTP response code {res['code']} from Etherscan")
            if res['code'] in ['401', '403', '429'] or str(res['code']).startswith('5'):
                self.errorState = True
            return None

        if not res['content']:
            self.info(f"No Etherscan data found for {qry}")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict):
            self.debug(f"Unexpected Etherscan response for {qry}")
            return None

        # Errors are HTTP 200 with status "0", the cause in "result":
        # {"status":"0","message":"NOTOK","result":"Invalid API Key (#err2)"}
        if str(data.get('status')) != '1':
            reason = str(data.get('result') or data.get('message'))
            lowered = reason.lower()
            # "Max rate limit reached" is the per-second throttle (3/s on the
            # free tier), so back off and try once more before giving up.
            if retry and 'rate limit' in lowered and 'daily' not in lowered:
                self.debug(f"Etherscan throttled the request for {qry}, retrying: {reason}")
                time.sleep(max(float(self.opts['pause']), 1))
                return self.query(qry, retry=False)
            if 'api key' in lowered or 'deprecated' in lowered or 'rate limit' in lowered:
                self.error(f"Etherscan API error: {reason}")
                self.errorState = True
            else:
                self.info(f"No Etherscan data found for {qry}: {reason}")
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
            self.error("You enabled sfp_etherscan but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        data = self.query(eventData)
        if data is None:
            return

        # The balance is a decimal string of wei; anything else ("NaN", "1e5", a message) is not a balance
        result = data.get('result')
        if not isinstance(result, str) or not result.isdigit():
            self.debug(f"Etherscan returned a non-numeric balance for {eventData}: {result}")
            return

        try:
            balance = self.formatBalance(result)
        except (TypeError, ValueError, InvalidOperation):
            self.debug(f"Etherscan returned a non-numeric balance for {eventData}: {result}")
            return

        evt = SpiderFootEvent("ETHEREUM_BALANCE", f"{balance} ETH", self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent("RAW_RIR_DATA", json.dumps(data), self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_etherscan class
