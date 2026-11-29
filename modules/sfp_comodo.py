# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_comodo
# Purpose:     SpiderFoot plug-in for looking up whether hosts are blocked by
#              Comodo Secure DNS.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     30/05/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import dns.resolver

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_comodo(SpiderFootPlugin):

    meta = {
        'name': "Comodo Secure DNS",
        'summary': "Check if a host would be blocked by Comodo Secure DNS.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://www.comodo.com/secure-dns/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://www.comodo.com/secure-dns/switch/",
                "http://warn.recursive.dnsbycomodo.com/",
                "https://www.comodo.com/secure-dns/secure-dns-assets/dowloads/ccs-dome-shield-whitepaper-threat-intelligence.pdf",
                "https://www.comodo.com/secure-dns/secure-dns-assets/dowloads/domeshield-all-use-cases.pdf",
            ],
            'favIcon': "https://www.comodo.com/favicon.ico",
            'logo': "https://www.comodo.com/new-assets/images/logo.png",
            'description': "Comodo Secure DNS is a domain name resolution service "
            "that resolves your DNS requests through our worldwide network of redundant DNS servers, "
            "bringing you the most reliable fully redundant DNS service anywhere, for a safer, "
            "smarter and faster Internet experience."
        }
    }

    opts = {
    }

    optdescs = {
    }

    results = None

    nameservers = ["8.26.56.26", "8.20.247.20"]

    # Comodo Secure DNS does not refuse blocked hosts: it answers with the
    # address of its warning page, warn.recursive.dnsbycomodo.com.
    blockAddresses = [
        '52.15.96.207',
        '2600:1f14:9da:ce01:8928:5564:9fe5:cd8f',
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
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_COHOST",
        ]

    def query(self, nameserver, qaddr):
        """Ask one Comodo Secure DNS server whether it redirects a host to its warning page.

        Args:
            nameserver (str): Comodo Secure DNS server
            qaddr (str): host name

        Returns:
            bool: True if the host is redirected to the warning page, False if it
            resolved normally, None if the server gave no usable answer.
        """
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [nameserver]
        # The service drops many queries; give it time to retry.
        res.timeout = 3
        res.lifetime = 6

        try:
            addrs = self.sf.normalizeDNS(res.resolve(qaddr))
        except Exception as e:
            self.debug(f"Unable to resolve {qaddr} using Comodo Secure DNS {nameserver}: {e}")
            return None

        self.debug(f"Addresses returned by {nameserver}: {addrs}")

        if not addrs:
            return None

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

        # The two servers do not always agree, so a host counts as blocked
        # when either of them sends it to the warning page.
        blockedBy = next((ns for ns in self.nameservers if self.query(ns, eventData)), None)

        if not blockedBy:
            return

        self.debug(f"{eventData} blocked by Comodo Secure DNS ({blockedBy})")

        evt = SpiderFootEvent(blacklist_type, f"Comodo Secure DNS [{eventData}]", self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent(malicious_type, f"Comodo Secure DNS [{eventData}]", self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_comodo class
