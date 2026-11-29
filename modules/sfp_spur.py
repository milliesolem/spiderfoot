# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_spur
# Purpose:      Spiderfoot plugin to search spur.us API for any
#               malicious activity by the target
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     12/06/2020
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_spur(SpiderFootPlugin):

    meta = {
        'name': "spur.us",
        'summary': "Identify VPN, proxy and Tor exits and other anonymous infrastructure behind IP addresses found, using the spur.us Context API.",
        'flags': ["apikey"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://spur.us/",
            'model': "COMMERCIAL_ONLY",
            'references': [
                "https://docs.spur.us/context-api",
                "https://docs.spur.us/context-api/endpoints"
            ],
            'apiKeyInstructions': [
                "Visit https://spur.us",
                "Register an account",
                "Pay for a subscription",
                "Navigate to https://app.spur.us/ and open the Context API tokens page",
                "Create a token with the Context API permission and copy it"
            ],
            'favIcon': "https://www.google.com/s2/favicons?domain=https://spur.us",
            'logo': "https://spur.us/app/horizontal_logo.svg",
            'description': "We expose VPNs, residential proxies, botnets, anonymization behavior, geo-fraud, and more. "
            "Anonymous infrastructure has changed; it is time the security industry caught up.\n"
            "Identify commercial and private VPN exit points along with the name of the service. "
            "We expose over 80 different commercial providers.",
        }
    }

    opts = {
        'api_key': '',
        'checkaffiliates': True,
        'subnetlookup': False,
        'netblocklookup': True,
        'maxnetblock': 24,
        'maxsubnet': 24
    }

    # Option descriptions. Delete any options not applicable to this module.
    optdescs = {
        "api_key": "spur.us API Key",
        'checkaffiliates': "Check affiliates?",
        'subnetlookup': "Look up all IPs on subnets which your target is a part of?",
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible blacklisted hosts on the same target subdomain/domain?",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'maxsubnet': "If looking up subnets, the maximum subnet size to look up all the IPs within (CIDR value, 24 = /24, 16 = /16, etc.)"
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    # For a list of all events, check sfdb.py.
    def watchedEvents(self):
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "NETBLOCK_OWNER",
            "NETBLOCK_MEMBER",
            "AFFILIATE_IPADDR",
            "AFFILIATE_IPV6_ADDRESS"
        ]

    # What events this module produces
    def producedEvents(self):
        return [
            "IP_ADDRESS",
            "MALICIOUS_IPADDR",
            "RAW_RIR_DATA",
            "GEOINFO",
            "COMPANY_NAME",
            "MALICIOUS_AFFILIATE_IPADDR",
            "VPN_HOST",
            "PROXY_HOST",
            "TOR_EXIT_NODE"
        ]

    # Look up the IP address with the spur.us Context API v2
    # https://docs.spur.us/context-api/endpoints
    def queryIPAddress(self, ipAddr):

        headers = {
            'Accept': "application/json",
            'Token': self.opts['api_key']
        }

        res = self.sf.fetchUrl(
            'https://api.spur.us/v2/context/' + ipAddr,
            headers=headers,
            timeout=15,
            useragent=self.opts['_useragent']
        )

        code = res.get('code')

        if code in ['401', '403']:
            self.error("Invalid, revoked or under-privileged spur.us API token. Please check the Context API token.")
            self.errorState = True
            return None

        if code == '429':
            self.error("No spur.us Context API queries left for this billing period.")
            self.errorState = True
            return None

        if code in ['400', '404']:
            self.debug(f"spur.us has no context for {ipAddr} (HTTP {code}).")
            return None

        if code != '200':
            self.error("Unable to fetch data from spur.us")
            return None

        try:
            data = json.loads(res.get('content') or '')
        except Exception as e:
            self.error(f"Error processing JSON response from spur.us: {e}")
            return None

        if not isinstance(data, dict):
            self.error("Unexpected response from spur.us")
            return None

        return data

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Always check if the API key is set and complain if it isn't, then set
        # self.errorState to avoid this being a continual complaint during the scan.
        if self.opts['api_key'] == "":
            self.error("You enabled sfp_spur but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName == 'NETBLOCK_OWNER':
            if not self.opts['netblocklookup']:
                return

            if IPNetwork(eventData).prefixlen < self.opts['maxnetblock']:
                self.debug("Network size bigger than permitted: "
                           + str(IPNetwork(eventData).prefixlen) + " > "
                           + str(self.opts['maxnetblock']))
                return

        if eventName == 'NETBLOCK_MEMBER':
            if not self.opts['subnetlookup']:
                return

            if IPNetwork(eventData).prefixlen < self.opts['maxsubnet']:
                self.debug("Network size bigger than permitted: "
                           + str(IPNetwork(eventData).prefixlen) + " > "
                           + str(self.opts['maxsubnet']))
                return

        qrylist = list()
        if eventName.startswith("NETBLOCK_"):
            for ipaddr in IPNetwork(eventData):
                qrylist.append(str(ipaddr))
                self.results[str(ipaddr)] = True
        else:
            # If user has enabled affiliate checking
            if eventName.startswith("AFFILIATE_") and not self.opts['checkaffiliates']:
                return
            qrylist.append(eventData)

        for addr in qrylist:

            if self.checkForStop() or self.errorState:
                return

            data = self.queryIPAddress(addr)

            if data is None:
                continue

            # For netblocks, create the event for the IP address to link to later
            if eventName.startswith("NETBLOCK_"):
                pevent = SpiderFootEvent("IP_ADDRESS", addr, self.__name__, event)
                self.notifyListeners(pevent)
            else:
                pevent = event

            evt = SpiderFootEvent("RAW_RIR_DATA", json.dumps(data), self.__name__, pevent)
            self.notifyListeners(evt)

            # Descriptive events are not reported for affiliates.
            affiliate = eventName.startswith("AFFILIATE_")

            location = data.get('location')
            if isinstance(location, dict) and not affiliate:
                geoInfo = ", ".join([str(_f) for _f in [location.get('city'), location.get('state'), location.get('country')] if _f])
                if geoInfo:
                    evt = SpiderFootEvent("GEOINFO", geoInfo, self.__name__, pevent)
                    self.notifyListeners(evt)

            asData = data.get('as')
            orgName = data.get('organization')
            if not orgName and isinstance(asData, dict):
                orgName = asData.get('organization')

            if orgName and not affiliate:
                evt = SpiderFootEvent("COMPANY_NAME", orgName, self.__name__, pevent)
                self.notifyListeners(evt)

            tunnels = [t for t in (data.get('tunnels') or []) if isinstance(t, dict)]
            if not tunnels:
                continue

            operators = list()
            tunnelTypes = set()
            for tunnel in tunnels:
                tunnelTypes.add(str(tunnel.get('type') or '').upper())
                operator = tunnel.get('operator')
                if operator and operator not in operators:
                    operators.append(operator)

            if not affiliate:
                for tunnelType, evtType in [('VPN', 'VPN_HOST'), ('PROXY', 'PROXY_HOST'), ('TOR', 'TOR_EXIT_NODE')]:
                    if tunnelType in tunnelTypes:
                        evt = SpiderFootEvent(evtType, addr, self.__name__, pevent)
                        self.notifyListeners(evt)

            maliciousIPDesc = "spur.us [" + str(addr) + "]\n"
            maliciousIPDesc += "Tunnels : " + ", ".join(sorted(t for t in tunnelTypes if t))
            if operators:
                maliciousIPDesc += "\nOperators : " + ", ".join(operators)
            risks = [str(r) for r in (data.get('risks') or [])]
            if risks:
                maliciousIPDesc += "\nRisks : " + ", ".join(risks)

            if affiliate:
                evt = SpiderFootEvent("MALICIOUS_AFFILIATE_IPADDR", maliciousIPDesc, self.__name__, event)
            else:
                evt = SpiderFootEvent("MALICIOUS_IPADDR", maliciousIPDesc, self.__name__, pevent)
            self.notifyListeners(evt)

# End of sfp_spur class
