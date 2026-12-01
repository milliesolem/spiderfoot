# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_blockchain
# Purpose:      SpiderFoot plug-in to look up a bitcoin or bitcoin cash wallet's
#               balance by querying the Blockchain.com Explorer's APIs.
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
from spiderfoot import cryptocurrency


class sfp_blockchain(SpiderFootPlugin):

    meta = {
        'name': "Blockchain",
        'summary': "Queries blockchain.info to find the balance of identified bitcoin and bitcoin cash wallet addresses.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Public Registries"],
        'dataSource': {
            'website': "https://www.blockchain.com/explorer",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://www.blockchain.com/explorer/docs",
                "https://api.haskoin.com/bch/"
            ],
            'favIcon': "https://www.blockchain.com/static/favicon.ico",
            'logo': "https://www.blockchain.com/static/favicon.ico",
            'description': "The Blockchain.com Explorer is a block explorer for the Bitcoin, Ethereum "
            "and Bitcoin Cash blockchains.\n"
            "Its public Blockchain Data API returns the balance, number of transactions and "
            "total received for any Bitcoin address. Bitcoin Cash balances come from the Haskoin "
            "Store that serves the Explorer's Bitcoin Cash pages, at api.blockchain.info/haskoin-store. "
            "Requests without an API key are served under the default rate limits.",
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
        return ['BITCOIN_ADDRESS', 'BITCOIN_CASH_ADDRESS']

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["BITCOIN_BALANCE", "BITCOIN_CASH_BALANCE"]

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

    def fetchJson(self, url: str, address: str):
        res = self.sf.fetchUrl(
            url,
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent']
        )

        if res['code'] == '429':
            self.error("You are being rate-limited by blockchain.info")
            self.errorState = True
            return None

        if res['code'] != '200':
            # 400 {"error":"user-error","message":"invalid address"} (Bitcoin) and
            # 404 {"error":"not-found-or-invalid-arg",...} (Bitcoin Cash) for addresses it does not recognise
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

    def queryBalance(self, address: str):
        return self.fetchJson("https://blockchain.info/balance?active=" + urllib.parse.quote(address, safe=''), address)

    def queryCashBalance(self, address: str):
        """Balance of a Bitcoin Cash address from the Explorer's Haskoin Store.

        Args:
            address (str): plain CashAddr address in canonical form ("bitcoincash:q...")

        Returns:
            dict: {"address": "bitcoincash:q...", "confirmed": n, "unconfirmed": n, ...}
        """
        payload = address.partition(':')[2]
        return self.fetchJson(
            f"https://api.blockchain.info/haskoin-store/bch/address/{urllib.parse.quote(payload, safe='')}/balance",
            address)

    def handleCashAddress(self, event, address: str) -> None:
        data = self.queryCashBalance(address)
        if not isinstance(data, dict):
            return

        if data.get('address') != address:
            self.debug(f"Unexpected response for {address}: answer for {data.get('address')}")
            return

        # What the address holds counting unconfirmed transactions, like
        # blockchain.info's final_balance; unconfirmed spends are negative.
        confirmed, unconfirmed = data.get('confirmed'), data.get('unconfirmed')
        if not all(isinstance(n, int) and not isinstance(n, bool) for n in (confirmed, unconfirmed)) \
                or confirmed + unconfirmed < 0:
            self.debug(f"Unexpected response for {address}: {confirmed}, {unconfirmed}")
            return

        evt = SpiderFootEvent("BITCOIN_CASH_BALANCE", f"{self.formatBalance(confirmed + unconfirmed)} BCH",
                              self.__name__, event)
        self.notifyListeners(evt)

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if eventName == 'BITCOIN_CASH_ADDRESS':
            # CashAddr is case-insensitive and the prefix optional, and a token-aware
            # address ("z...", "r...") holds its coins under the plain one, for which
            # Haskoin answers; "bitcoincash:q..." stands for all these forms
            plain = cryptocurrency.cashaddr_plain(eventData)
            if plain is None:
                self.debug(f"Skipping {eventData}, not a valid Bitcoin Cash address")
                return
            eventData = plain

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName == 'BITCOIN_CASH_ADDRESS':
            self.handleCashAddress(event, eventData)
            return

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
