# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_dns_for_family
# Purpose:     Check if a host would be blocked by DNS for Family.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2021-10-11
# Copyright:   (c) bcoles 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

import dns.resolver

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_dns_for_family(SpiderFootPlugin):

    meta = {
        'name': "DNS for Family",
        'summary': "Check if a host would be blocked by DNS for Family.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://dnsforfamily.com/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://dnsforfamily.com/",
                "https://dnsforfamily.com/dns-servers",
                "https://dnsforfamily.com/faqs",
            ],
            'favIcon': "https://dnsforfamily.com/Icons/favicon-32x32.png",
            'logo': "https://dnsforfamily.com/Templates/assets/images/logo.svg",
            'description': "DNS for Family provides free DNS servers that filter websites for family use. "
            "These DNS servers block porn and other adult websites, and enforce safe search in search engines, "
            "while also providing protection from malware, ads, gambling and other harmful websites."
        }
    }

    opts = {
    }

    optdescs = {
    }

    results = None

    # DNS for Family answers 0.0.0.0 (:: over AAAA) for blocked hosts;
    # 159.69.10.249 is the block page address it used to answer with.
    blockAddresses = [
        '0.0.0.0',
        '::',
        '159.69.10.249',
    ]

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "INTERNET_NAME",
            "AFFILIATE_INTERNET_NAME",
            "CO_HOSTED_SITE"
        ]

    def producedEvents(self):
        return [
            "BLACKLISTED_INTERNET_NAME",
            "BLACKLISTED_AFFILIATE_INTERNET_NAME",
            "BLACKLISTED_COHOST",
        ]

    def queryAddr(self, qaddr):
        if not qaddr:
            return None

        res = dns.resolver.Resolver(configure=False)
        res.nameservers = ["94.130.180.225", "78.47.64.161"]

        try:
            return res.resolve(qaddr)
        except Exception as e:
            self.debug(f"Unable to resolve {qaddr} using DNS for Family: {e}")

        return None

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventData in self.results:
            return

        self.results[eventData] = True

        if eventName == "INTERNET_NAME":
            blacklist_type = "BLACKLISTED_INTERNET_NAME"
        elif eventName == "AFFILIATE_INTERNET_NAME":
            blacklist_type = "BLACKLISTED_AFFILIATE_INTERNET_NAME"
        elif eventName == "CO_HOSTED_SITE":
            blacklist_type = "BLACKLISTED_COHOST"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        addrs = self.sf.normalizeDNS(self.queryAddr(eventData))

        if not any(addr in self.blockAddresses for addr in addrs):
            return

        self.debug(f"{eventData} blocked by DNS for Family: {addrs}")
        evt = SpiderFootEvent(blacklist_type, f"DNS for Family [{eventData}]", self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_dns_for_family class
