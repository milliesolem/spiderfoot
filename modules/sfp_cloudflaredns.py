# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_cloudflaredns
# Purpose:      SpiderFoot plug-in for looking up whether hosts are blocked by
#               CloudFlare family and malware filtering DNS servers.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     11/05/2020
# Copyright:   (c) Steve Micallef 2020
# Licence:     MIT
# -------------------------------------------------------------------------------

import dns.resolver

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_cloudflaredns(SpiderFootPlugin):

    meta = {
        'name': "CloudFlare DNS",
        'summary': "Check if a host would be blocked by CloudFlare DNS.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://www.cloudflare.com/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://developers.cloudflare.com/1.1.1.1/setup/",
                "https://blog.cloudflare.com/introducing-1-1-1-1-for-families/",
            ],
            'favIcon': "https://www.cloudflare.com/img/favicon/favicon-32x32.png",
            'logo': "https://www.cloudflare.com/img/logo-web-badges/cf-logo-on-white-bg.svg",
            'description': "1.1.1.1 for Families is the easiest way to add a layer of protection to "
            "your home network and protect it from malware and adult content. "
            "1.1.1.1 for Families leverages Cloudflare’s global network to ensure "
            "that it is fast and secure around the world.",
        }
    }

    opts = {
    }

    optdescs = {
    }

    results = None

    blockAddress = '0.0.0.0'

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
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_COHOST",
        ]

    def query(self, nameservers, qaddr):
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = nameservers

        try:
            return res.resolve(qaddr)
        except Exception as e:
            self.debug(f"Unable to resolve {qaddr} using CloudFlare DNS {nameservers}: {e}")

        return None

    def queryFamilyDNS(self, qaddr):
        return self.query(["1.1.1.3", "1.0.0.3"], qaddr)

    def queryMalwareDNS(self, qaddr):
        return self.query(["1.1.1.2", "1.0.0.2"], qaddr)

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventData in self.results:
            return

        self.results[eventData] = True

        if eventName == "INTERNET_NAME":
            malicious_type = "MALICIOUS_INTERNET_NAME"
            blacklist_type = "BLACKLISTED_INTERNET_NAME"
        elif eventName == "AFFILIATE_INTERNET_NAME":
            malicious_type = "MALICIOUS_AFFILIATE_INTERNET_NAME"
            blacklist_type = "BLACKLISTED_AFFILIATE_INTERNET_NAME"
        elif eventName == "CO_HOSTED_SITE":
            malicious_type = "MALICIOUS_COHOST"
            blacklist_type = "BLACKLISTED_COHOST"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        # Blocked hosts resolve to 0.0.0.0 (and :: over AAAA).
        malware = self.sf.normalizeDNS(self.queryMalwareDNS(eventData))

        if self.blockAddress in malware:
            self.debug(f"{eventData} blocked by CloudFlare Malware DNS")
            evt = SpiderFootEvent(blacklist_type, f"CloudFlare - Malware [{eventData}]", self.__name__, event)
            self.notifyListeners(evt)

            evt = SpiderFootEvent(malicious_type, f"CloudFlare - Malware [{eventData}]", self.__name__, event)
            self.notifyListeners(evt)
            return

        # The family servers block malware too, so without an answer from
        # the malware servers a family block cannot be told apart.
        if not malware:
            return

        family = self.sf.normalizeDNS(self.queryFamilyDNS(eventData))

        if self.blockAddress in family:
            self.debug(f"{eventData} blocked by CloudFlare Family DNS")
            evt = SpiderFootEvent(blacklist_type, f"CloudFlare - Family [{eventData}]", self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_cloudflaredns class
