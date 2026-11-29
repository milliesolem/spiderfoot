# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_voipbl
# Purpose:     Check if an IP address or netblock is malicious according to VoIPBL
#              VoIP Blacklist.
#
# Author:       steve@binarypool.com
#
# Created:     14/12/2013
# Copyright:   (c) Steve Micallef, 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

import bisect

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_voipbl(SpiderFootPlugin):

    meta = {
        'name': "VoIP Blacklist (VoIPBL)",
        'summary': "Check if an IP address or netblock is malicious according to VoIP Blacklist (VoIPBL).",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://voipbl.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://voipbl.org/#install",
                "https://voipbl.org/#advanced"
            ],
            'favIcon': "",
            'logo': "https://voipbl.org/images/scopserv.png",
            'description': "VoIPBL is a distributed VoIP blacklist that is aimed to protect against\n"
            "VoIP Fraud and minimizing abuse for network that have publicly accessible PBXs."
        }
    }

    opts = {
        'checkaffiliates': True,
        'cacheperiod': 18,
        'checknetblocks': True,
        'checksubnets': True
    }

    optdescs = {
        'checkaffiliates': "Apply checks to affiliates?",
        'cacheperiod': "Hours to cache list data before re-fetching.",
        'checknetblocks': "Report if any malicious IPs are found within owned netblocks?",
        'checksubnets': "Check if any malicious IPs are found within the same subnet of the target?"
    }

    results = None
    errorState = False
    blacklist = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.blacklist = None

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "IP_ADDRESS",
            "AFFILIATE_IPADDR",
            "NETBLOCK_MEMBER",
            "NETBLOCK_OWNER",
        ]

    def producedEvents(self):
        return [
            "BLACKLISTED_IPADDR",
            "BLACKLISTED_AFFILIATE_IPADDR",
            "BLACKLISTED_SUBNET",
            "BLACKLISTED_NETBLOCK",
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_SUBNET",
            "MALICIOUS_NETBLOCK",
        ]

    def queryBlacklist(self, target, targetType):
        """Check whether an IP address or netblock overlaps the blacklist.

        Args:
            target (str): IPv4 address or netblock
            targetType (str): "ip" or "netblock"

        Returns:
            bool: blacklisted
        """
        blacklist = self.retrieveBlacklist()

        if not blacklist:
            return False

        try:
            network = IPNetwork(target)
        except Exception as e:
            self.debug(f"Invalid {targetType} {target}: {e}")
            return False

        starts, ends = blacklist
        # Ranges are sorted and disjoint: only the last one starting at or
        # before the end of the target can overlap it.
        idx = bisect.bisect_right(starts, network.last) - 1
        if idx < 0 or ends[idx] < network.first:
            return False

        if targetType == "netblock":
            self.debug(f"Blacklisted IP addresses found within netblock/subnet {target} in VoIP Blacklist (VoIPBL).")
        else:
            self.debug(f"IP address {target} found in VoIP Blacklist (VoIPBL).")

        return True

    def retrieveBlacklist(self):
        if self.blacklist is not None:
            return self.blacklist

        blacklist = self.sf.cacheGet('voipbl', self.opts.get('cacheperiod', 18))

        if blacklist is not None:
            self.blacklist = self.parseBlacklist(blacklist)
            return self.blacklist

        res = self.sf.fetchUrl(
            "https://voipbl.org/update",
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
        )

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from VoIP Blacklist (VoIPBL).")
            self.errorState = True
            return None

        if res['content'] is None:
            self.error("Received no content from VoIP Blacklist (VoIPBL)")
            self.errorState = True
            return None

        blacklist = self.parseBlacklist(res['content'])

        # An error page served with HTTP 200 parses to nothing; do not cache it.
        if not blacklist[0] and not res['content'].lstrip().startswith('# TOTAL NETBLOCK'):
            self.error("Received an unexpected response from VoIP Blacklist (VoIPBL)")
            self.errorState = True
            return None

        self.sf.cachePut("voipbl", res['content'])

        self.blacklist = blacklist
        return self.blacklist

    def parseBlacklist(self, blacklist):
        """Parse plaintext blacklist

        The list is one IPv4 CIDR per line under a "# TOTAL NETBLOCK: n" header.

        Args:
            blacklist (str): plaintext blacklist from VoIP Blacklist (VoIPBL)

        Returns:
            tuple: sorted, merged range start and end integers ([starts], [ends])
        """
        ranges = list()

        if not blacklist:
            return ([], [])

        for cidr in blacklist.split('\n'):
            cidr = cidr.strip()
            if not cidr:
                continue
            if cidr.startswith('#'):
                continue

            try:
                network = IPNetwork(cidr)
            except Exception:
                continue

            if network.version != 4:
                continue

            ranges.append((network.first, network.last))

        ranges.sort()

        starts = list()
        ends = list()
        for first, last in ranges:
            if ends and first <= ends[-1] + 1:
                ends[-1] = max(ends[-1], last)
                continue
            starts.append(first)
            ends.append(last)

        return (starts, ends)

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        if self.errorState:
            return

        self.results[eventData] = True

        if eventName == 'IP_ADDRESS':
            targetType = 'ip'
            malicious_type = "MALICIOUS_IPADDR"
            blacklist_type = "BLACKLISTED_IPADDR"
        elif eventName == 'AFFILIATE_IPADDR':
            if not self.opts.get('checkaffiliates', False):
                return
            targetType = 'ip'
            malicious_type = "MALICIOUS_AFFILIATE_IPADDR"
            blacklist_type = "BLACKLISTED_AFFILIATE_IPADDR"
        elif eventName == 'NETBLOCK_OWNER':
            if not self.opts.get('checknetblocks', False):
                return
            targetType = 'netblock'
            malicious_type = "MALICIOUS_NETBLOCK"
            blacklist_type = "BLACKLISTED_NETBLOCK"
        elif eventName == 'NETBLOCK_MEMBER':
            if not self.opts.get('checksubnets', False):
                return
            targetType = 'netblock'
            malicious_type = "MALICIOUS_SUBNET"
            blacklist_type = "BLACKLISTED_SUBNET"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        self.debug(f"Checking maliciousness of {eventData} ({eventName}) with VoIP Blacklist (VoIPBL)")

        if not self.queryBlacklist(eventData, targetType):
            return

        url = f"https://voipbl.org/check/?ip={eventData}"
        text = f"VoIP Blacklist (VoIPBL) [{eventData}]\n<SFURL>{url}</SFURL>"

        evt = SpiderFootEvent(malicious_type, text, self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent(blacklist_type, text, self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_voipbl class
