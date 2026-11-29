# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_adguard_dns
# Purpose:     SpiderFoot plug-in for looking up whether hosts are blocked by
#              AdGuard DNS servers.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2021-10-11
# Copyright:   (c) bcoles 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

import dns.resolver

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_adguard_dns(SpiderFootPlugin):

    meta = {
        'name': "AdGuard DNS",
        'summary': "Check if a host would be blocked by AdGuard DNS.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://adguard-dns.io/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://adguard-dns.io/en/public-dns.html",
                "https://adguard-dns.io/kb/general/dns-providers/",
                "https://adguard-dns.io/kb/general/dns-filtering/",
            ],
            'favIcon': "https://st2.adguardcdn.com/favicons/dns/favicon.ico",
            'logo': "https://st2.adguardcdn.com/favicons/dns/apple-touch-icon.png",
            'description': "AdGuard DNS is a foolproof way to block Internet ads that does not require installing any applications. "
            "It is easy to use, absolutely free, easily set up on any device, and provides you with minimal necessary functions "
            "to block ads, counters, malicious websites, and adult content."
        }
    }

    opts = {
    }

    optdescs = {
    }

    results = None

    # Answers AdGuard DNS gives in place of the real address of a blocked host.
    # 0.0.0.0 / :: is returned for ad and tracker domains, 94.140.14.33
    # (standard-block.dns.adguard.com) for malware and phishing domains, and
    # 94.140.14.35 (family-block.dns.adguard.com) for adult content.
    blockAddresses = [
        '0.0.0.0',
        '::',
        '94.140.14.33',
        '94.140.14.35',
    ]

    securityBlockAddresses = [
        '94.140.14.33',
    ]

    familyBlockAddress = '94.140.14.35'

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
        except dns.resolver.NXDOMAIN:
            self.debug(f"{qaddr} does not exist according to AdGuard DNS")
        except Exception as e:
            self.debug(f"Unable to resolve {qaddr} using AdGuard DNS: {e}")

        return None

    def queryDefaultDNS(self, qaddr):
        return self.query(["94.140.14.14", "94.140.15.15"], qaddr)

    def queryFamilyDNS(self, qaddr):
        return self.query(["94.140.14.15", "94.140.15.16"], qaddr)

    def isBlocked(self, addrs):
        return any(addr in self.blockAddresses for addr in addrs)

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

        # The family servers apply the default filters as well, so a host
        # blocked by the default servers is reported once, as such.
        default = self.sf.normalizeDNS(self.queryDefaultDNS(eventData))

        if self.isBlocked(default):
            blockFilter, addrs = "Default Filter", default
        else:
            family = self.sf.normalizeDNS(self.queryFamilyDNS(eventData))

            if not self.isBlocked(family):
                return

            # Without an answer from the default servers, only the family
            # block page shows that the family filter is the one blocking;
            # 0.0.0.0 and the security block page come from the default filter.
            if default or self.familyBlockAddress in family:
                blockFilter, addrs = "Family Filter", family
            else:
                blockFilter, addrs = "Default Filter", family

        self.debug(f"{eventData} blocked by AdGuard {blockFilter}: {addrs}")
        evt = SpiderFootEvent(blacklist_type, f"AdGuard - {blockFilter} [{eventData}]", self.__name__, event)
        self.notifyListeners(evt)

        if any(addr in self.securityBlockAddresses for addr in addrs):
            evt = SpiderFootEvent(malicious_type, f"AdGuard - {blockFilter} [{eventData}]", self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_adguard_dns class
