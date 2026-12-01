# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_cryptoaddress
# Purpose:      Identify Tron, TON, Litecoin, Monero, Dogecoin, Bitcoin Cash,
#               XRP and Dash addresses in web pages, profiles and pastes, and
#               Bitcoin and Ethereum addresses in profiles and pastes.
#
# Created:     2026-12-01
# Licence:     MIT
# -------------------------------------------------------------------------------

from spiderfoot import SpiderFootEvent, SpiderFootPlugin
from spiderfoot import cryptocurrency

# Every coin is looked for, except Bitcoin and Ethereum in web pages: those
# are left to sfp_bitcoin and sfp_ethereum, which read only web pages, so
# nothing is reported twice.
COIN_TYPES = list(cryptocurrency.COINS)
WEB_COIN_TYPES = [t for t in COIN_TYPES if t not in ('BITCOIN_ADDRESS', 'ETHEREUM_ADDRESS')]


class sfp_cryptoaddress(SpiderFootPlugin):

    meta = {
        'name': "Cryptocurrency Address Finder",
        'summary': "Identify Tron, TON, Litecoin, Monero, Dogecoin, Bitcoin Cash, XRP and Dash addresses "
        "in web pages, profile descriptions and pastes, and Bitcoin and Ethereum addresses in profile "
        "descriptions and pastes.",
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
    # and the account names it reads on chain (DESCRIPTION_ABSTRACT of an
    # address) are skipped, so addresses never feed back into lookups.
    def watchedEvents(self):
        return ["TARGET_WEB_CONTENT", "DESCRIPTION_ABSTRACT", "LEAKSITE_CONTENT", "DARKNET_MENTION_CONTENT"]

    def producedEvents(self):
        return list(COIN_TYPES)

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # sfp_trongrid, sfp_tonapi and sfp_xrpscan describe an address with the
        # name its owner gave it on chain; an address written there is not
        # looked up in turn.
        if eventName == 'DESCRIPTION_ABSTRACT' and event.sourceEvent is not None \
                and event.sourceEvent.eventType in cryptocurrency.COINS:
            self.debug(f"Skipping the description of a cryptocurrency address from {srcModuleName}")
            return

        # The same page or description often arrives more than once
        contentHash = self.sf.hashstring(eventData)
        if contentHash in self.results:
            return
        self.results[contentHash] = True

        # Each address is checked against its checksum before it is reported
        types = WEB_COIN_TYPES if eventName == 'TARGET_WEB_CONTENT' else COIN_TYPES
        for eventType, address in cryptocurrency.find(eventData, types):
            # Ethereum addresses are case insensitive
            key = f"{eventType}:{address.lower() if eventType == 'ETHEREUM_ADDRESS' else address}"
            if key in self.results:
                continue
            self.results[key] = True

            self.info(f"Found {cryptocurrency.COINS[eventType].label}: {address}")
            self.notifyListeners(SpiderFootEvent(eventType, address, self.__name__, event))

# End of sfp_cryptoaddress class
