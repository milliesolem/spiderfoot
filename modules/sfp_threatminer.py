# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_threatminer
# Purpose:      Query ThreatMiner.org using their API.
#
# Author:      Steve Micallef
#
# Created:     12/07/2019
# Copyright:   (c) Steve Micallef 2019
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
from datetime import datetime

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_threatminer(SpiderFootPlugin):

    meta = {
        'name': "ThreatMiner",
        'summary': "Obtain information from ThreatMiner's database for passive DNS and threat intelligence.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://www.threatminer.org/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://www.threatminer.org/api.php",
                "https://www.threatminer.org/features.php"
            ],
            'favIcon': "https://www.threatminer.org/images/favicon.gif",
            'logo': "https://www.threatminer.org/images/logo.png",
            'description': "ThreatMiner is a threat intelligence portal designed to enable analysts to research under a single interface. "
            "It is used in the SANS FOR578 Cyber Threat Intelligence course.\n"
            "Threat intelligence and intrusion analysts who regularly perform research "
            "into malware and network infrastructure often find the need to rely on "
            "mutliple websites that individually holds a small piece of the larger puzzle.",
        }
    }
    # Default options
    opts = {
        'verify': True,
        'netblocklookup': False,
        'maxnetblock': 24,
        'subnetlookup': False,
        'maxsubnet': 24,
        'maxcohost': 100,
        "age_limit_days": 90,
        "delay": 6
    }

    # Option descriptions
    optdescs = {
        'verify': 'Verify that any hostnames found on the target domain still resolve?',
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible blacklisted hosts on the same target subdomain/domain?",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'subnetlookup': "Look up all IPs on subnets which your target is a part of?",
        'maxsubnet': "If looking up subnets, the maximum subnet size to look up all the IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'maxcohost': "Stop reporting co-hosted sites after this many are found, as it would likely indicate web hosting.",
        "age_limit_days": "Ignore records older than this many days. 0 = Unlimited.",
        "delay": "Delay between requests, in seconds. ThreatMiner allows 10 queries per minute."
    }

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    errorState = False
    cohostcount = 0
    reportedhosts = None
    checkedips = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.reportedhosts = self.tempStorage()
        self.checkedips = self.tempStorage()
        self.cohostcount = 0
        self.errorState = False

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["IP_ADDRESS", "DOMAIN_NAME", "NETBLOCK_OWNER",
                "NETBLOCK_MEMBER"]

    # What events this module produces
    def producedEvents(self):
        return ["INTERNET_NAME", "INTERNET_NAME_UNRESOLVED", "CO_HOSTED_SITE"]

    def query(self, qry, querytype):
        if self.sf.validIP(qry):
            tgttype = "host"
        else:
            tgttype = "domain"

        if querytype == "subs":
            queryurl = "/v2/" + tgttype + ".php?q={0}&rt=5"
        if querytype == "passive":
            queryurl = "/v2/" + tgttype + ".php?q={0}&rt=2"

        threatminerurl = "https://api.threatminer.org"
        url = threatminerurl + queryurl.format(qry)
        res = self.sf.fetchUrl(url, timeout=10, useragent="SpiderFoot")

        time.sleep(self.opts['delay'])

        code = res['code']
        if code is None or code.startswith('5'):
            # Unreachable, or Cloudflare reporting the origin down (52x):
            # give up for this scan instead of timing out on every event.
            self.error(f"ThreatMiner is unavailable (HTTP {code}).")
            self.errorState = True
            return None

        if code == '429':
            self.error("You are being rate-limited by ThreatMiner.")
            self.errorState = True
            return None

        if not res['content']:
            self.info("No ThreatMiner info found for " + qry)
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from ThreatMiner: {e}")
            return None

        if not isinstance(data, dict):
            self.error("Unexpected response from ThreatMiner.")
            return None

        # status_code is "200" when results are found and "404" when not.
        if str(data.get('status_code', '200')) != '200':
            self.info("No ThreatMiner info found for " + qry)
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

        if eventName == "IP_ADDRESS":
            qrylist.append(eventData)

        # qrylist now contains all IPs we want to look up
        for qry in qrylist:
            if self.checkForStop() or self.errorState:
                return

            evtType = "CO_HOSTED_SITE"
            ret = self.query(qry, "passive")
            if ret is None:
                self.info("No Passive DNS info for " + qry)
                continue

            res = ret.get("results")
            if not res or not isinstance(res, list):
                continue

            self.debug("Found passive DNS results in ThreatMiner")
            for rec in res:
                if not isinstance(rec, dict):
                    continue

                # Skip stuff with no date
                if not rec.get('last_seen'):
                    continue

                try:
                    last_seen = datetime.strptime(rec['last_seen'], '%Y-%m-%d %H:%M:%S')
                except (TypeError, ValueError):
                    self.debug(f"Unparseable last_seen date: {rec['last_seen']}")
                    continue

                last_ts = int(time.mktime(last_seen.timetuple()))
                age_limit_ts = int(time.time()) - (86400 * self.opts['age_limit_days'])
                if self.opts['age_limit_days'] > 0 and last_ts < age_limit_ts:
                    self.debug("Record found but too old, skipping.")
                    continue

                host = rec.get('domain')
                if not host or host == eventData:
                    continue
                if self.getTarget().matches(host, includeParents=True):
                    if self.opts['verify'] and not self.sf.resolveHost(host) and not self.sf.resolveHost6(host):
                        evt = SpiderFootEvent("INTERNET_NAME_UNRESOLVED", host, self.__name__, event)
                    else:
                        evt = SpiderFootEvent("INTERNET_NAME", host, self.__name__, event)
                    self.notifyListeners(evt)
                    self.reportedhosts[host] = True
                    continue

                if self.cohostcount < self.opts['maxcohost']:
                    e = SpiderFootEvent(evtType, host, self.__name__, event)
                    self.notifyListeners(e)
                    self.cohostcount += 1

        if eventName == "DOMAIN_NAME":
            ret = self.query(eventData, "subs")
            if ret is None:
                self.debug("No hosts found")
                return

            hosts = ret.get("results")
            if not hosts or not isinstance(hosts, list):
                self.debug("No hosts found")
                return

            self.debug("Found host results in ThreatMiner")

            for host in hosts:
                if not isinstance(host, str) or not host:
                    continue

                host = host.lower().rstrip('.')

                if host in self.reportedhosts or host == eventData:
                    continue

                if not self.getTarget().matches(host, includeParents=True):
                    continue

                self.reportedhosts[host] = True

                if self.opts['verify'] and not self.sf.resolveHost(host) and not self.sf.resolveHost6(host):
                    evt = SpiderFootEvent("INTERNET_NAME_UNRESOLVED", host, self.__name__, event)
                else:
                    evt = SpiderFootEvent("INTERNET_NAME", host, self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_threatminer class
