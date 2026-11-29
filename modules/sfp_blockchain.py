# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_blockchain
# Purpose:      SpiderFoot plug-in to look up a bitcoin wallet's balance by
#               querying blockchain.info.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     18/06/2017
# Copyright:   (c) Steve Micallef 2017
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import urllib.parse
from decimal import Decimal, InvalidOperation

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_blockchain(SpiderFootPlugin):

    meta = {
        'name': "Blockchain",
        'summary': "Queries blockchain.info to find the balance of identified bitcoin wallet addresses.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Public Registries"],
        'dataSource': {
            'website': "https://www.blockchain.com/explorer",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://www.blockchain.com/explorer/docs"
            ],
            'favIcon': "https://www.blockchain.com/static/favicon.ico",
            'logo': "https://www.blockchain.com/static/favicon.ico",
            'description': "The Blockchain.com Explorer is a block explorer for the Bitcoin, Ethereum "
            "and Bitcoin Cash blockchains.\n"
            "Its public Blockchain Data API returns the balance, number of transactions and "
            "total received for any Bitcoin address. Requests without an API key are served "
            "under the default rate limits.",
        }
    }

    # Default options
    opts = {}
    optdescs = {}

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
        return ['BITCOIN_ADDRESS']

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["BITCOIN_BALANCE"]

    @staticmethod
    def formatBalance(satoshi) -> str:
        """Express a balance in satoshi as BTC without float rounding or exponent notation.

        Args:
            satoshi (int): balance in satoshi

        Returns:
            str: balance in BTC, e.g. "107.73197529" or "0.0"
        """
        btc = f"{Decimal(satoshi) / Decimal(100000000):.8f}".rstrip('0')
        if btc.endswith('.'):
            btc += '0'
        return btc

    def queryBalance(self, address: str):
        res = self.sf.fetchUrl(
            "https://blockchain.info/balance?active=" + urllib.parse.quote(address, safe=''),
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent']
        )

        if res['code'] == '429':
            self.error("You are being rate-limited by blockchain.info")
            self.errorState = True
            return None

        if res['code'] != '200':
            # 400 {"error":"user-error","message":"invalid address"} for addresses it does not recognise
            self.info(f"No Blockchain info found for {address} (HTTP {res['code']})")
            return None

        if not res['content']:
            self.info(f"No Blockchain info found for {address}")
            return None

        try:
            return json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")

        return None

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        # Wallet balance
        data = self.queryBalance(eventData)
        if not isinstance(data, dict):
            return

        # Bech32 addresses are case-insensitive and the answer is keyed by the
        # lower-case form ("BC1Q..." comes back as "bc1q..."); base58 keys are exact.
        key = eventData
        if key not in data and eventData.lower().startswith('bc1'):
            key = eventData.lower()

        try:
            balance = self.formatBalance(data[key]['final_balance'])
        except (KeyError, TypeError, ValueError, InvalidOperation) as e:
            self.debug(f"Unexpected response for {eventData}: {e}")
            return

        evt = SpiderFootEvent("BITCOIN_BALANCE", f"{balance} BTC", self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_blockchain class
