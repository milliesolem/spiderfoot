# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_cleanbrowsing
# Purpose:     SpiderFoot plug-in for looking up whether hosts are blocked by
#              CleanBrowsing.org DNS content filters
#              (https://cleanbrowsing.org/filters).
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     30/05/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import dns.rdatatype
import dns.resolver

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_cleanbrowsing(SpiderFootPlugin):

    meta = {
        'name': "CleanBrowsing.org",
        'summary': "Check if a host would be blocked by CleanBrowsing.org DNS content filters.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://cleanbrowsing.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://cleanbrowsing.org/filters",
                "https://cleanbrowsing.org/how-it-works",
                "https://cleanbrowsing.org/getting-started"
            ],
            'favIcon': "https://cleanbrowsing.org/favicon.ico",
            'logo': "https://cleanbrowsing.org/images/logos/CleanBrowsing-logo-large-2019-Orange-II.png",
            'description': "You get to decide what type of content is allowed in your home or network via our "
            "DNS-based content filtering service. Parents can protect their kids from adult content, "
            "schools can be CIPA compliant and businesses can block malicious domains and "
            "gain visibility into their network.\n"
            "CleanBrowsing is a DNS-based content filtering service that offers a safe way to browse the web without surprises. "
            "It intercepts domain requests and filter sites that should be blocked, based on your requirements. "
            "Our free family filter, for example, blocks adult content, while still allowing Google, "
            "Youtube, Bing, DuckDuckGo and the rest of the web to load safely.",
        }
    }

    opts = {
    }

    optdescs = {
    }

    results = None

    # CleanBrowsing answers NXDOMAIN for blocked hosts on most of its
    # resolvers; the Adult filter secondary (185.228.169.11) answers with
    # its block page instead.
    blockAddresses = [
        '185.228.168.254',
        '100::',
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

    @staticmethod
    def isFilterResponse(nxdomain):
        """Tell a CleanBrowsing block apart from a host that does not exist publicly.

        A real NXDOMAIN carries the SOA record of the enclosing zone that
        does exist (spiderfoot.net. for intranet.spiderfoot.net).
        CleanBrowsing's block answers come from its response policy zone and
        carry an SOA record for the blocked name itself
        (cleanbrowsing.rpz.noc.org).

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

    def query(self, nameservers, qaddr, rdtype='A'):
        """Look up a host on one CleanBrowsing filter.

        Args:
            nameservers (list): the filter's resolvers
            qaddr (str): host name
            rdtype (str): record type to ask for

        Returns:
            bool: True if the host resolved normally, False if the filter
            blocked it, None if the filter could not be asked or does not know
            the host (a real NXDOMAIN, e.g. for an internal name).
        """
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = nameservers

        try:
            addrs = self.sf.normalizeDNS(res.resolve(qaddr, rdtype))
        except dns.resolver.NXDOMAIN as e:
            if not self.isFilterResponse(e):
                self.debug(f"{qaddr} does not exist in public DNS according to CleanBrowsing DNS {nameservers}")
                return None
            self.debug(f"{qaddr} was blocked by CleanBrowsing DNS {nameservers}")
            return False
        except Exception as e:
            self.debug(f"Unable to resolve {qaddr} using CleanBrowsing DNS {nameservers}: {e}")
            return None

        self.debug(f"Addresses returned: {addrs}")

        if any(addr in self.blockAddresses for addr in addrs):
            return False

        return True

    def queryFamilyDNS(self, qaddr, rdtype='A'):
        return self.query(["185.228.168.168", "185.228.169.168"], qaddr, rdtype)

    def queryAdultDNS(self, qaddr, rdtype='A'):
        return self.query(["185.228.168.10", "185.228.169.11"], qaddr, rdtype)

    def querySecurityDNS(self, qaddr, rdtype='A'):
        return self.query(["185.228.168.9", "185.228.169.9"], qaddr, rdtype)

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

        # Check that it resolves first, as it becomes a valid
        # malicious host only if NOT resolved by CleanBrowsing DNS.
        if self.sf.resolveHost(eventData):
            rdtype = 'A'
        elif self.sf.resolveHost6(eventData):
            rdtype = 'AAAA'
        else:
            return

        # The filters are nested: Adult also blocks what Security blocks, and
        # Family also blocks what Adult blocks. Report the narrowest filter
        # that blocks the host.
        if self.querySecurityDNS(eventData, rdtype) is False:
            self.debug(f"{eventData} was blocked by CleanBrowsing Security DNS")
            evt = SpiderFootEvent(
                blacklist_type,
                f"CleanBrowsing DNS - Security [{eventData}]",
                self.__name__,
                event
            )
            self.notifyListeners(evt)

            evt = SpiderFootEvent(
                malicious_type,
                f"CleanBrowsing DNS - Security [{eventData}]",
                self.__name__,
                event
            )
            self.notifyListeners(evt)
            return

        if self.queryAdultDNS(eventData, rdtype) is False:
            self.debug(f"{eventData} was blocked by CleanBrowsing Adult DNS")
            evt = SpiderFootEvent(
                blacklist_type,
                f"CleanBrowsing DNS - Adult [{eventData}]",
                self.__name__,
                event
            )
            self.notifyListeners(evt)
            return

        if self.queryFamilyDNS(eventData, rdtype) is False:
            self.debug(f"{eventData} was blocked by CleanBrowsing Family DNS")
            evt = SpiderFootEvent(
                blacklist_type,
                f"CleanBrowsing DNS - Family [{eventData}]",
                self.__name__,
                event
            )
            self.notifyListeners(evt)

# End of sfp_cleanbrowsing class
