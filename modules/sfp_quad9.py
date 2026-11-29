# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_quad9
# Purpose:      SpiderFoot plug-in for looking up whether hosts are blocked by
#               Quad9 (9.9.9.9, 149.112.112.112)
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     04/02/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import dns.rdatatype
import dns.resolver

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_quad9(SpiderFootPlugin):

    meta = {
        'name': "Quad9",
        'summary': "Check if a host would be blocked by Quad9 DNS.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://quad9.net/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://quad9.net/support/faq/",
                "https://docs.quad9.net/",
            ],
            'favIcon': "https://quad9.net/favicon.svg",
            'logo': "https://quad9.net/images/logo.svg",
            'description': "Quad9 brings together cyber threat intelligence about malicious domains "
            "from a variety of public and private sources and blocks access "
            "to those malicious domains when your system attempts to contact them.\n"
            "When you use Quad9, attackers and malware cannot leverage the known malicious domains to control your systems, "
            "and their ability to steal your data or cause harm will be hindered. "
            "Quad9 is an effective and easy way to add an additional layer of security to your infrastructure for free.",
        }
    }

    opts = {
    }

    optdescs = {
    }

    results = None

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

    @staticmethod
    def isFilterResponse(nxdomain):
        """Tell a Quad9 block apart from a host that does not exist publicly.

        A real NXDOMAIN carries the SOA record of the enclosing zone that
        does exist (spiderfoot.net. for intranet.spiderfoot.net). Quad9 makes
        up its block answers: they carry no SOA record at all.

        Args:
            nxdomain (dns.resolver.NXDOMAIN): the exception resolve() raised

        Returns:
            bool: True unless a response proves the name really does not exist
        """
        responses = getattr(nxdomain, 'kwargs', {}).get('responses') or {}

        for qname, msg in responses.items():
            for rrset in msg.authority:
                if rrset.rdtype == dns.rdatatype.SOA and rrset.name != qname:
                    return False

        return True

    def query(self, qry, rdtype='A'):
        """Look up a host on Quad9.

        Args:
            qry (str): host name
            rdtype (str): record type to ask for

        Returns:
            bool: True if the host resolved, False if Quad9 blocked it
            (a made-up NXDOMAIN answer), None if Quad9 could not be asked or
            does not know the host (a real NXDOMAIN, e.g. for an internal name).
        """
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = ["9.9.9.9", "149.112.112.112"]

        try:
            addrs = res.resolve(qry, rdtype)
            self.debug(f"Addresses returned: {addrs}")
        except dns.resolver.NXDOMAIN as e:
            if not self.isFilterResponse(e):
                self.debug(f"{qry} does not exist in public DNS according to Quad9")
                return None
            self.debug(f"{qry} was blocked by Quad9")
            return False
        except Exception as e:
            self.debug(f"Unable to resolve {qry} using Quad9: {e}")
            return None

        if addrs:
            return True
        return None

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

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

        # Check that it resolves first, as it becomes a valid
        # malicious host only if NOT resolved by Quad9.
        if self.sf.resolveHost(eventData):
            rdtype = 'A'
        elif self.sf.resolveHost6(eventData):
            rdtype = 'AAAA'
        else:
            return

        # Only Quad9's made-up NXDOMAIN answer is a block; a timeout, or a
        # host that resolves locally but not in public DNS, tells us nothing.
        if self.query(eventData, rdtype) is not False:
            return

        evt = SpiderFootEvent(
            blacklist_type,
            f"Quad9 [{eventData}]\n<SFURL>https://quad9.net/result/?url={eventData}</SFURL>",
            self.__name__,
            event
        )
        self.notifyListeners(evt)

        evt = SpiderFootEvent(
            malicious_type,
            f"Quad9 [{eventData}]\n<SFURL>https://quad9.net/result/?url={eventData}</SFURL>",
            self.__name__,
            event
        )
        self.notifyListeners(evt)

# End of sfp_quad9 class
