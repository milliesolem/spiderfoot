# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_bitcoin
# Purpose:      SpiderFoot plug-in for scanning retrieved content by other
#               modules (such as sfp_spider) and identifying bitcoin numbers.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     27/05/2017
# Copyright:   (c) Steve Micallef 2017
# Licence:     MIT
# -------------------------------------------------------------------------------

from spiderfoot import SpiderFootEvent, SpiderFootPlugin
from spiderfoot import cryptocurrency


class sfp_bitcoin(SpiderFootPlugin):

    meta = {
        'name': "Bitcoin Finder",
        'summary': "Identify bitcoin addresses in scraped webpages.",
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

    def watchedEvents(self):
        return ["TARGET_WEB_CONTENT"]

    def producedEvents(self):
        return ["BITCOIN_ADDRESS"]

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        sourceData = self.sf.hashstring(eventData)

        if sourceData in self.results:
            return

        self.results[sourceData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Legacy Base58Check addresses ("1...", "3...") and native SegWit
        # addresses ("bc1..."), each checked against its checksum; testnet
        # addresses and keys are not reported. Bech32 is case insensitive,
        # so those are reported in lower case, their canonical form.
        for _, address in cryptocurrency.find(eventData, ['BITCOIN_ADDRESS']):
            self.debug(f"Bitcoin address match: {address}")
            evt = SpiderFootEvent("BITCOIN_ADDRESS", address, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_bitcoin class
