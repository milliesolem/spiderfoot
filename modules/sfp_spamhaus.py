# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_spamhaus
# Purpose:      SpiderFoot plug-in for looking up whether IPs/Netblocks/Domains
#               appear in the Spamhaus block lists, indicating potential open-relays,
#               open proxies, malicious servers, vulnerable servers, etc.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     07/01/2014
# Copyright:   (c) Steve Micallef 2014
# Licence:     MIT
# -------------------------------------------------------------------------------

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_spamhaus(SpiderFootPlugin):

    meta = {
        'name': "Spamhaus Zen",
        'summary': "Check if a netblock or IP address is in the Spamhaus Zen database.",
        'flags': ["apikey-optional"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://www.spamhaus.org/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://www.spamhaus.org/blocklists/zen-blocklist/",
                "https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/",
                "https://docs.spamhaus.com/datasets/docs/source/10-data-type-documentation/datasets/040-zones.html",
                "https://docs.spamhaus.com/datasets/docs/source/70-access-methods/data-query-service/040-dqs-queries.html",
                "https://www.spamhaus.org/resource-hub/dnsbl/using-our-public-mirrors-check-your-return-codes-now/",
                "https://www.spamhaus.org/faqs/dnsbl-usage/",
                "https://www.spamhaus.com/data-access/free-data-query-service/",
            ],
            'apiKeyInstructions': [
                "The API key is optional: without one the free public mirrors (zen.spamhaus.org) are queried, "
                "which Spamhaus refuses through public/open DNS resolvers and most cloud providers' resolvers.",
                "Visit https://www.spamhaus.com/data-access/free-data-query-service/",
                "Register a free Data Query Service (DQS) account and verify your e-mail address",
                "The DQS key is listed in the Spamhaus portal; it is queried as <key>.zen.dq.spamhaus.net",
            ],
            'favIcon': "https://www.spamhaus.org/favicon.ico",
            'logo': "https://www.spamhaus.org/favicon.ico",
            'description': "The Spamhaus Project is an international nonprofit organization that "
            "tracks spam and related cyber threats such as phishing, malware and botnets, "
            "provides realtime actionable and highly accurate threat intelligence to "
            "the Internet's major networks, corporations and security vendors, "
            "and works with law enforcement agencies to identify and pursue spam and malware sources worldwide. "
            "ZEN is the combination of all Spamhaus IP-based DNSBLs into one single powerful and comprehensive "
            "blocklist to make querying faster and simpler. It contains the SBL, SBLCSS, XBL and PBL blocklists.",
        }
    }

    opts = {
        'api_key': '',
        'netblocklookup': True,
        'maxnetblock': 24,
        'subnetlookup': True,
        'maxsubnet': 24
    }

    optdescs = {
        'api_key': "Spamhaus Data Query Service (DQS) key. Optional, but the free public mirrors refuse queries made through public/open DNS resolvers.",
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible blacklisted hosts on the same target subdomain/domain?",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'subnetlookup': "Look up all IPs on subnets which your target is a part of for blacklisting?",
        'maxsubnet': "If looking up subnets, the maximum subnet size to look up all the IPs within (CIDR value, 24 = /24, 16 = /16, etc.)"
    }

    results = None
    errorState = False
    resolverChecked = False

    # ZEN return codes:
    # https://docs.spamhaus.com/datasets/docs/source/10-data-type-documentation/datasets/040-zones.html
    # 127.0.0.5 - 127.0.0.7 are currently unused XBL codes, kept for older data.
    checks = {
        '127.0.0.2': "Spamhaus (Zen) - Spammer",
        '127.0.0.3': "Spamhaus (Zen) - Spammer",
        '127.0.0.4': "Spamhaus (Zen) - Proxies, Trojans, etc.",
        '127.0.0.5': "Spamhaus (Zen) - Proxies, Trojans, etc.",
        '127.0.0.6': "Spamhaus (Zen) - Proxies, Trojans, etc.",
        '127.0.0.7': "Spamhaus (Zen) - Proxies, Trojans, etc.",
        '127.0.0.9': "Spamhaus (Zen) - Hijacked or leased to spammers (DROP)",
        '127.0.0.10': "Spamhaus (Zen) - End-user IP range, should not send mail directly (PBL)",
        '127.0.0.11': "Spamhaus (Zen) - End-user IP range, should not send mail directly (PBL)",
        '127.0.0.30': "Spamhaus (Zen) - Botnet controller (BCL)",
    }

    # The Policy Block List describes address space, not behaviour.
    policyCodes = ['127.0.0.10', '127.0.0.11']

    # Answers in 127.255.255.0/24 are errors, never listings.
    errorCodes = {
        '127.255.255.250': "Spamhaus DQS key is disabled",
        '127.255.255.251': "Spamhaus DQS key is used illegally",
        '127.255.255.252': "Spamhaus rejected malformed request",
        '127.255.255.254': "Spamhaus denied query via public/open resolver; set a DQS key or use a resolver of your own",
        '127.255.255.255': "Spamhaus rejected query due to excessive number of queries",
    }

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.errorState = False
        self.resolverChecked = False
        self.results = self.tempStorage()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            'IP_ADDRESS',
            'AFFILIATE_IPADDR',
            'NETBLOCK_OWNER',
            'NETBLOCK_MEMBER'
        ]

    def producedEvents(self):
        return [
            "BLACKLISTED_IPADDR",
            "BLACKLISTED_AFFILIATE_IPADDR",
            "BLACKLISTED_SUBNET",
            "BLACKLISTED_NETBLOCK",
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_NETBLOCK",
            "MALICIOUS_SUBNET",
        ]

    # Swap 1.2.3.4 to 4.3.2.1
    def reverseAddr(self, ipaddr):
        if not self.sf.validIP(ipaddr):
            self.debug(f"Invalid IPv4 address {ipaddr}")
            return None
        return '.'.join(reversed(ipaddr.split('.')))

    def zone(self):
        """DNS zone to query: the DQS zone when a key is set, the public mirrors otherwise.

        Returns:
            str: DNS zone
        """
        if self.opts.get('api_key'):
            return f"{self.opts['api_key']}.zen.dq.spamhaus.net"
        return 'zen.spamhaus.org'

    def queryAddr(self, qaddr):
        """Query Spamhaus Zen DNS for an IPv4 address.

        Args:
            qaddr (str): IPv4 address.

        Returns:
            list: Spamhaus Zen DNS entries
        """
        if not self.sf.validIP(qaddr):
            self.debug(f"Invalid IPv4 address {qaddr}")
            return None

        try:
            lookup = f"{self.reverseAddr(qaddr)}.{self.zone()}"
            self.debug(f"Checking Spamhaus Zen blacklist for {qaddr}")
            # DQS query names carry the key: keep them out of sflib's log lines.
            return self.sf.resolveHost(lookup, quiet=bool(self.opts.get('api_key')))
        except Exception as e:
            self.debug(f"Spamhaus Zen did not resolve {qaddr}: {e}")

        return None

    def checkErrorCodes(self, res):
        """Report Spamhaus error answers.

        Args:
            res (list): DNS answers

        Returns:
            bool: True if the answers contain an error code
        """
        found = False
        for result in res or []:
            k = str(result)
            if not k.startswith('127.255.255.'):
                continue
            found = True
            self.error(self.errorCodes.get(k, f"Spamhaus returned error code {k}"))
            if k != '127.255.255.252':
                self.errorState = True
        return found

    def checkResolver(self):
        """Look up the 127.0.0.2 test point once per scan.

        Spamhaus answers queries arriving through public resolvers with an
        error code, and some resolvers (Google Public DNS for example) answer
        NXDOMAIN instead, which would otherwise look like a clean result for
        every address.

        Returns:
            bool: True if the resolver returns Spamhaus data
        """
        self.resolverChecked = True
        res = self.queryAddr('127.0.0.2')

        if self.checkErrorCodes(res):
            self.errorState = True
            return False

        if '127.0.0.2' not in [str(r) for r in res or []]:
            if self.opts.get('api_key'):
                # DQS answers SERVFAIL for an unknown key.
                self.error("Spamhaus DQS did not return the Spamhaus Zen test point for 127.0.0.2. Check the DQS key.")
            else:
                self.error("The DNS resolver did not return the Spamhaus Zen test point for 127.0.0.2, "
                           "so it is probably blocked by Spamhaus. Set a DQS key or use a resolver of your own.")
            self.errorState = True
            return False

        return True

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventData in self.results:
            return

        self.results[eventData] = True

        if eventName == "AFFILIATE_IPADDR":
            malicious_type = "MALICIOUS_AFFILIATE_IPADDR"
            blacklist_type = "BLACKLISTED_AFFILIATE_IPADDR"
        elif eventName == "IP_ADDRESS":
            malicious_type = "MALICIOUS_IPADDR"
            blacklist_type = "BLACKLISTED_IPADDR"
        elif eventName == 'NETBLOCK_MEMBER':
            if not self.opts['subnetlookup']:
                return

            max_subnet = self.opts['maxsubnet']
            if IPNetwork(eventData).prefixlen < max_subnet:
                self.debug(f"Network size bigger than permitted: {IPNetwork(eventData).prefixlen} > {max_subnet}")
                return

            malicious_type = "MALICIOUS_SUBNET"
            blacklist_type = "BLACKLISTED_SUBNET"
        elif eventName == 'NETBLOCK_OWNER':
            if not self.opts['netblocklookup']:
                return

            max_netblock = self.opts['maxnetblock']
            if IPNetwork(eventData).prefixlen < max_netblock:
                self.debug(f"Network size bigger than permitted: {IPNetwork(eventData).prefixlen} > {max_netblock}")
                return

            malicious_type = "MALICIOUS_NETBLOCK"
            blacklist_type = "BLACKLISTED_NETBLOCK"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        if not self.resolverChecked and not self.checkResolver():
            return

        addrs = list()
        if eventName.startswith("NETBLOCK_"):
            for addr in IPNetwork(eventData):
                addrs.append(str(addr))
        else:
            addrs.append(eventData)

        for addr in addrs:
            if self.checkForStop():
                return

            if self.errorState:
                return

            res = self.queryAddr(addr)

            self.results[addr] = True

            if not res:
                continue

            if self.checkErrorCodes(res):
                continue

            self.debug(f"{addr} found in Spamhaus Zen DNS")

            for result in res:
                k = str(result)

                if k not in self.checks:
                    if not k.endswith('spamhaus.org') and not k.endswith('spamhaus.net'):
                        # This is an error. The "checks" dict may need to be updated.
                        self.error(f"Spamhaus Zen resolved address {addr} to unknown IP address {result} not found in Spamhaus Zen list.")
                    continue

                evt = SpiderFootEvent(blacklist_type, f"{self.checks[k]} [{addr}]", self.__name__, event)
                self.notifyListeners(evt)

                if k in self.policyCodes:
                    continue

                evt = SpiderFootEvent(malicious_type, f"{self.checks[k]} [{addr}]", self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_spamhaus class
