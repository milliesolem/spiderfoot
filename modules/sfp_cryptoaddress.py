# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_cryptoaddress
# Purpose:      Identify Tron, TON, Litecoin, Monero, Dogecoin, Bitcoin Cash,
#               XRP and Dash addresses in web pages, profiles and pastes.
#
# Created:     2026-12-01
# Licence:     MIT
# -------------------------------------------------------------------------------

from spiderfoot import SpiderFootEvent, SpiderFootPlugin
from spiderfoot import cryptocurrency

# Bitcoin and Ethereum addresses are left to sfp_bitcoin and sfp_ethereum.
COIN_TYPES = [t for t in cryptocurrency.COINS if t not in ('BITCOIN_ADDRESS', 'ETHEREUM_ADDRESS')]


class sfp_cryptoaddress(SpiderFootPlugin):

    meta = {
        'name': "Cryptocurrency Address Finder",
        'summary': "Identify Tron, TON, Litecoin, Monero, Dogecoin, Bitcoin Cash, XRP and Dash addresses "
        "in web pages, profile descriptions and pastes.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Content Analysis"]
    }

    opts = {}
    optdescs = {}

    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # Text in which people publish their addresses: web pages, the
    # descriptions and bios that sfp_telegram, sfp_discord, sfp_youtube,
    # sfp_forumaccounts and others report, pastes and dark web mentions.
    # Nothing a blockchain lookup emits (balances, RAW_RIR_DATA) is watched,
    # so addresses never feed back into their own lookups.
    def watchedEvents(self):
        return ["TARGET_WEB_CONTENT", "DESCRIPTION_ABSTRACT", "LEAKSITE_CONTENT", "DARKNET_MENTION_CONTENT"]

    def producedEvents(self):
        return list(COIN_TYPES)

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # The same page or description often arrives more than once
        contentHash = self.sf.hashstring(eventData)
        if contentHash in self.results:
            return
        self.results[contentHash] = True

        # Each address is checked against its checksum before it is reported
        for eventType, address in cryptocurrency.find(eventData, COIN_TYPES):
            key = f"{eventType}:{address}"
            if key in self.results:
                continue
            self.results[key] = True

            self.info(f"Found {cryptocurrency.COINS[eventType].label}: {address}")
            self.notifyListeners(SpiderFootEvent(eventType, address, self.__name__, event))

# End of sfp_cryptoaddress class
