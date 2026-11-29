# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_honeypot
# Purpose:     SpiderFoot plug-in for looking up whether IPs appear in the
#              ProjectHoneyPot.org database.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     16/04/2014
# Copyright:   (c) Steve Micallef 2014
# Licence:     MIT
# -------------------------------------------------------------------------------

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_honeypot(SpiderFootPlugin):

    meta = {
        'name': "Project Honey Pot",
        'summary': "Query the Project Honey Pot database for IP addresses.",
        'flags': ["apikey"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://www.projecthoneypot.org/",
            'model': "FREE_AUTH_UNLIMITED",
            'references': [
                "https://www.projecthoneypot.org/httpbl_api.php",
                "https://www.projecthoneypot.org/services_overview.php",
                "https://www.projecthoneypot.org/faq.php"
            ],
            'apiKeyInstructions': [
                "Visit https://www.projecthoneypot.org",
                "Sign up for a free account",
                "Navigate to https://www.projecthoneypot.org/httpbl_configure.php'",
                "Request for an API key",
                "The API key is listed under 'Your http:BL Access Key'"
            ],
            'favIcon': "https://www.projecthoneypot.org/favicon.ico",
            'logo': "https://www.projecthoneypot.org/images/php_logo.gif",
            'description': "Project Honey Pot is the first and only distributed system for identifying spammers "
            "and the spambots they use to scrape addresses from your website. "
            "Using the Project Honey Pot system you can install addresses "
            "that are custom-tagged to the time and IP address of a visitor to your site. "
            "If one of these addresses begins receiving email we not only can tell that the messages are spam, "
            "but also the exact moment when the address was harvested and the IP address that gathered it.",
        }
    }

    opts = {
        'api_key': "",
        'searchengine': False,
        'threatscore': 0,
        'timelimit': 30,
        'netblocklookup': True,
        'maxnetblock': 24,
        'subnetlookup': True,
        'maxsubnet': 24
    }

    optdescs = {
        'api_key': "ProjectHoneyPot.org API key.",
        'searchengine': "Include entries considered search engines?",
        'threatscore': "Threat score minimum, 0 being everything and 255 being only the most serious.",
        'timelimit': "Maximum days old an entry can be. 255 is the maximum, 0 means you'll get nothing.",
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible hosts on the same target subdomain/domain?",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'subnetlookup': "Look up all IPs on subnets which your target is a part of?",
        'maxsubnet': "If looking up subnets, the maximum subnet size to look up all the IPs within (CIDR value, 24 = /24, 16 = /16, etc.)"
    }

    results = None
    errorState = False

    # Visitor type bitset (fourth octet) according to:
    # https://www.projecthoneypot.org/httpbl_api.php
    visitor_types = [
        (1, "Suspicious"),
        (2, "Harvester"),
        (4, "Comment Spammer"),
    ]

    # Third octet of a search engine (type 0) answer
    search_engines = {
        0: "Undocumented",
        1: "AltaVista",
        2: "Ask",
        3: "Baidu",
        4: "Excite",
        5: "Google",
        6: "Looksmart",
        7: "Lycos",
        8: "MSN",
        9: "Yahoo",
        10: "Cuil",
        11: "InfoSeek",
        12: "Miscellaneous",
    }

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "IP_ADDRESS",
            "AFFILIATE_IPADDR",
            "NETBLOCK_OWNER",
            "NETBLOCK_MEMBER",
        ]

    def producedEvents(self):
        return [
            "BLACKLISTED_IPADDR",
            "BLACKLISTED_AFFILIATE_IPADDR",
            "BLACKLISTED_NETBLOCK",
            "BLACKLISTED_SUBNET",
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_NETBLOCK",
            "MALICIOUS_SUBNET",
        ]

    # Swap 1.2.3.4 to 4.3.2.1
    def reverseAddr(self, ipaddr):
        return '.'.join(reversed(ipaddr.split('.')))

    def visitorType(self, bitset):
        """Describe the visitor type bitset of an http:BL answer.

        Args:
            bitset (int): fourth octet of the answer

        Returns:
            str: human readable visitor type
        """
        names = [name for bit, name in self.visitor_types if bitset & bit]
        unknown = bitset & ~0x07
        if unknown:
            names.append(f"Unknown ({unknown})")
        return " & ".join(names) if names else f"Unknown ({bitset})"

    # Returns text about the IP status returned from DNS
    def parseDNS(self, addr):
        bits = addr.split(".")
        if len(bits) != 4 or not all(b.isdigit() for b in bits):
            # Not an address; it may be the query name, which carries the key.
            self.debug("Unexpected http:BL answer that is not an IPv4 address, ignoring")
            return None

        # The first octet is always 127; anything else is an error answer
        # (for example a malformed query or an invalid access key).
        if bits[0] != "127":
            self.debug(f"http:BL returned an error answer: {addr}")
            return None

        days, score, visitor = int(bits[1]), int(bits[2]), int(bits[3])

        # Type 0 is a search engine: the second octet is reserved and the third
        # is the search engine serial, so age and threat score do not apply.
        if visitor == 0:
            if not self.opts['searchengine']:
                return None
            engine = self.search_engines.get(score, f"Unknown ({score})")
            return f"Search Engine ({engine})"

        if days > self.opts['timelimit']:
            return None

        if score < self.opts['threatscore']:
            return None

        return f"{self.visitorType(visitor)}\nLast Activity: {days} days ago\nThreat Level: {score}"

    def queryAddr(self, qaddr, parentEvent):
        eventName = parentEvent.eventType

        text = None
        try:
            # The query name starts with the access key, so it is never
            # logged here, and sflib is asked to leave it out too.
            lookup = f"{self.opts['api_key']}.{self.reverseAddr(qaddr)}.dnsbl.httpbl.org"

            self.debug(f"Checking ProjectHoneyPot for {qaddr}")
            addrs = self.sf.resolveHost(lookup, quiet=True)
            if not addrs:
                return

            self.debug(f"Addresses returned: {addrs}")

            for addr in addrs:
                text = self.parseDNS(addr)
                if text is not None:
                    break
        except Exception as e:
            self.debug(f"ProjectHoneyPot did not resolve {qaddr}: {e}")

        if not text:
            return

        if eventName == "AFFILIATE_IPADDR":
            malicious_type = "MALICIOUS_AFFILIATE_IPADDR"
            blacklist_type = "BLACKLISTED_AFFILIATE_IPADDR"
        elif eventName == "IP_ADDRESS":
            malicious_type = "MALICIOUS_IPADDR"
            blacklist_type = "BLACKLISTED_IPADDR"
        elif eventName == "NETBLOCK_OWNER":
            malicious_type = "MALICIOUS_NETBLOCK"
            blacklist_type = "BLACKLISTED_NETBLOCK"
        elif eventName == "NETBLOCK_MEMBER":
            malicious_type = "MALICIOUS_SUBNET"
            blacklist_type = "BLACKLISTED_SUBNET"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        url = f"https://www.projecthoneypot.org/ip_{qaddr}"

        evt = SpiderFootEvent(malicious_type, f"ProjectHoneyPot ({qaddr}): {text}\n<SFURL>{url}</SFURL>", self.__name__, parentEvent)
        self.notifyListeners(evt)

        evt = SpiderFootEvent(blacklist_type, f"ProjectHoneyPot ({qaddr}): {text}\n<SFURL>{url}</SFURL>", self.__name__, parentEvent)
        self.notifyListeners(evt)

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {event.module}")

        if not self.opts['api_key']:
            self.error(f"You enabled {self.__class__.__name__} but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        if eventName == 'NETBLOCK_OWNER':
            if not self.opts['netblocklookup']:
                return

            max_netblock = self.opts['maxnetblock']
            if IPNetwork(eventData).prefixlen < max_netblock:
                self.debug(f"Network size bigger than permitted: {IPNetwork(eventData).prefixlen} > {max_netblock}")
                return

        if eventName == 'NETBLOCK_MEMBER':
            if not self.opts['subnetlookup']:
                return

            max_subnet = self.opts['maxsubnet']
            if IPNetwork(eventData).prefixlen < max_subnet:
                self.debug(f"Network size bigger than permitted: {IPNetwork(eventData).prefixlen} > {max_subnet}")
                return

        if eventName.startswith("NETBLOCK_"):
            for addr in IPNetwork(eventData):
                if self.checkForStop():
                    return
                self.queryAddr(str(addr), event)
        else:
            self.queryAddr(eventData, event)

# End of sfp_honeypot class
