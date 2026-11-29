# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_maltiverse
# Purpose:      Spiderfoot plugin to search Maltiverse API
#               for any malicious activity by the target
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     20/05/2020
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
from datetime import datetime, timezone

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_maltiverse(SpiderFootPlugin):

    meta = {
        'name': "Maltiverse",
        'summary': "Obtain information about any malicious activities involving IP addresses",
        'flags': ["apikey-optional"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://maltiverse.com",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://maltiverse.com/faq",
                "https://app.swaggerhub.com/apis-docs/maltiverse/api/1.0.0-oas3"
            ],
            'apiKeyInstructions': [
                "An API key is optional: without one the API allows 20 lookups a day per IP address",
                "Visit https://maltiverse.com/ and sign up for a free account",
                "Open your profile page and copy the API key (a JWT)",
            ],
            'favIcon': "https://maltiverse.com/favicon.ico",
            'logo': "https://maltiverse.com/assets/images/logo/logo.png",
            'description': "The Open IOC Search Engine.\n"
                           "Enhance your SIEM or Firewall and crosscheck your event data with "
                           "top quality Threat Intelligence information to highlight what requires action.",
        }
    }

    opts = {
        'api_key': '',
        'checkaffiliates': True,
        'subnetlookup': False,
        'netblocklookup': True,
        'maxnetblock': 24,
        'maxsubnet': 24,
        "age_limit_days": 30
    }

    # Option descriptions. Delete any options not applicable to this module.
    optdescs = {
        'api_key': "Optional Maltiverse API key. Raises the daily lookup limit.",
        'checkaffiliates': "Check affiliates?",
        'subnetlookup': "Look up all IPs on subnets which your target is a part of?",
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible blacklisted hosts on the same target subdomain/domain? Each IP is one lookup; without an API key Maltiverse allows 20 a day.",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'maxsubnet': "If looking up subnets, the maximum subnet size to look up all the IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        "age_limit_days": "Ignore any records older than this many days. 0 = unlimited.",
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
        return ["IP_ADDRESS", "NETBLOCK_OWNER", "NETBLOCK_MEMBER",
                "AFFILIATE_IPADDR"]

    # What events this module produces
    def producedEvents(self):
        return ["IP_ADDRESS", "AFFILIATE_IPADDR", "MALICIOUS_IPADDR", "RAW_RIR_DATA",
                "MALICIOUS_AFFILIATE_IPADDR"]

    # Check whether the IP Address is malicious using Maltiverse API
    # https://app.swaggerhub.com/apis-docs/maltiverse/api/1.0.0-oas3#/IPv4/getIP
    def queryIPAddress(self, qry):
        headers = {
            'Accept': "application/json",
        }

        if self.opts['api_key']:
            headers['Authorization'] = f"Bearer {self.opts['api_key']}"

        res = self.sf.fetchUrl(
            'https://api.maltiverse.com/ip/' + str(qry),
            headers=headers,
            timeout=15,
            useragent=self.opts['_useragent']
        )

        # 400 is returned for addresses that are not public, e.g. 192.0.2.1.
        if res['code'] == "400":
            self.debug(f"Bad request. {qry} is not a valid public IP address")
            return None

        if res['code'] == "401":
            self.error("Maltiverse rejected the API key.")
            self.errorState = True
            return None

        if res['code'] == "429":
            self.error("You have exceeded the Maltiverse daily lookup limit; set an API key to raise it.")
            self.errorState = True
            return None

        if res['code'] == "404":
            self.debug(f"No information found from Maltiverse for {qry}")
            return None

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from Maltiverse.")
            return None

        if not res['content']:
            return None

        try:
            data = json.loads(res['content'])
        except Exception:
            self.error("Incorrectly formatted data received as JSON response")
            return None

        if not isinstance(data, dict):
            return None

        return data

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Don't look up stuff twice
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
            if eventName == "AFFILIATE_IPADDR" and not self.opts['checkaffiliates']:
                return
            qrylist.append(eventData)

        for addr in qrylist:

            if self.checkForStop():
                return

            if self.errorState:
                return

            data = self.queryIPAddress(addr)

            if data is None:
                continue

            maliciousIP = data.get('ip_addr')

            if maliciousIP is None:
                continue

            if addr != maliciousIP:
                self.error("Reported address doesn't match requested, skipping")
                continue

            # Maltiverse keeps historic sightings for well-known infrastructure
            # (8.8.8.8 has dozens) but classifies it as "whitelist".
            if data.get('classification') == "whitelist":
                self.debug(f"{addr} is whitelisted by Maltiverse, skipping")
                continue

            blacklistedRecords = data.get('blacklist')

            if blacklistedRecords is None or len(blacklistedRecords) == 0:
                self.debug("No blacklist information found for IP")
                continue

            maliciousIPDesc = f"Maltiverse [{maliciousIP}]\n"
            descriptions = list()
            now = datetime.fromtimestamp(time.time(), tz=timezone.utc)

            for blacklistedRecord in blacklistedRecords:
                if not isinstance(blacklistedRecord, dict):
                    continue

                lastSeen = blacklistedRecord.get('last_seen')
                if lastSeen is None:
                    continue

                try:
                    lastSeenDate = datetime.strptime(str(lastSeen), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                except Exception:
                    self.error("Invalid date in JSON response, skipping")
                    continue

                difference = (now - lastSeenDate).days
                if int(self.opts["age_limit_days"]) > 0 and difference > int(self.opts["age_limit_days"]):
                    self.debug("Record found is older than age limit, skipping")
                    continue

                description = " - DESCRIPTION : " + str(blacklistedRecord.get("description")) + "\n"
                if description not in descriptions:
                    descriptions.append(description)

            if not descriptions:
                self.debug(f"No recent blacklist records for {addr}")
                continue

            maliciousIPDesc += "".join(descriptions)

            maliciousIPDescHash = self.sf.hashstring(maliciousIPDesc)
            if maliciousIPDescHash in self.results:
                continue
            self.results[maliciousIPDescHash] = True

            # Data is reported about the IP Address
            if eventName.startswith("NETBLOCK_"):
                ipType = "IP_ADDRESS" if eventName == "NETBLOCK_OWNER" else "AFFILIATE_IPADDR"
                pevent = SpiderFootEvent(ipType, addr, self.__name__, event)
                self.notifyListeners(pevent)
            else:
                pevent = event

            evt = SpiderFootEvent("RAW_RIR_DATA", json.dumps(data), self.__name__, pevent)
            self.notifyListeners(evt)

            if eventName in ["AFFILIATE_IPADDR", "NETBLOCK_MEMBER"]:
                evt = SpiderFootEvent("MALICIOUS_AFFILIATE_IPADDR", maliciousIPDesc, self.__name__, pevent)
            else:
                evt = SpiderFootEvent("MALICIOUS_IPADDR", maliciousIPDesc, self.__name__, pevent)
            self.notifyListeners(evt)

# End of sfp_maltiverse class
