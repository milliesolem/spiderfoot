# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_greynoise
# Purpose:      Query GreyNoise's API
#
# Author:       Steve Micallef
# Updated By:   Brad Chiappetta, GreyNoise
#
# Created:      20/11/2018
# Updated:      29-Nov-2026 (GreyNoise API v3)
# Copyright:    (c) Steve Micallef
# Licence:      MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse
from datetime import datetime, timezone

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_greynoise(SpiderFootPlugin):

    meta = {
        "name": "GreyNoise",
        "summary": "Obtain IP enrichment data from GreyNoise",
        "flags": ["apikey"],
        "useCases": ["Investigate", "Passive"],
        "categories": ["Reputation Systems"],
        "dataSource": {
            "website": "https://greynoise.io/",
            "model": "FREE_AUTH_LIMITED",
            "references": [
                "https://docs.greynoise.io/reference/v3ip",
                "https://docs.greynoise.io/reference/gnqlv3query",
                "https://docs.greynoise.io/docs/using-the-greynoise-query-language-gnql",
            ],
            "apiKeyInstructions": [
                "Visit https://viz.greynoise.io/signup",
                "Sign up for an account (accounts on free mail providers get no API key)",
                "Navigate to https://viz.greynoise.io/account/api-key",
                "The API key is listed under 'API Key'",
                "Netblock lookups use GNQL, which needs a plan that includes it",
            ],
            "favIcon": "https://viz.greynoise.io/favicon.ico",
            "logo": "https://viz.greynoise.io/_nuxt/img/greynoise-logo.dccd59d.png",
            "description": "At GreyNoise, we collect and analyze untargeted, widespread, "
            "and opportunistic scan and attack activity that reaches every server directly connected to the Internet. "
            "Mass scanners (such as Shodan and Censys), search engines, bots, worms, "
            "and crawlers generate logs and events omnidirectionally on every IP address in the IPv4 space. "
            "GreyNoise gives you the ability to filter this useless noise out.",
        },
    }

    # Default options
    opts = {
        "api_key": "",
        "age_limit_days": 30,
        "netblocklookup": True,
        "maxnetblock": 24,
        "subnetlookup": True,
        "maxsubnet": 24
    }

    # Option descriptions
    optdescs = {
        "api_key": "GreyNoise API Key.",
        "age_limit_days": "Ignore any records older than this many days. 0 = unlimited.",
        "netblocklookup": "Look up netblocks deemed to be owned by your target for possible blacklisted hosts on the same target subdomain/domain?",
        "maxnetblock": "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        "subnetlookup": "Look up subnets which your target is a part of for blacklisting?",
        "maxsubnet": "If looking up subnets, the maximum subnet size to look up all the IPs within (CIDR value, 24 = /24, 16 = /16, etc.)"
    }

    # Only these GreyNoise classifications describe hostile activity.
    MALICIOUS_CLASSIFICATIONS = ["malicious", "suspicious"]

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["IP_ADDRESS", "AFFILIATE_IPADDR", "NETBLOCK_MEMBER", "NETBLOCK_OWNER"]

    # What events this module produces
    def producedEvents(self):
        return [
            "IP_ADDRESS",
            "AFFILIATE_IPADDR",
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
            "COMPANY_NAME",
            "GEOINFO",
            "BGP_AS_MEMBER",
            "OPERATING_SYSTEM",
            "RAW_RIR_DATA",
        ]

    def queryIP(self, qry, qry_type):
        """Query the GreyNoise v3 API.

        Args:
            qry (str): IP address or CIDR
            qry_type (str): "ip" for an IP lookup, anything else for a GNQL netblock query

        Returns:
            list: IP records, each with 'ip' and 'internet_scanner_intelligence', or None
        """
        headers = {
            "key": self.opts["api_key"],
            "Accept": "application/json",
        }

        if qry_type == "ip":
            self.debug(f"Querying GreyNoise for IP: {qry}")
            url = f"https://api.greynoise.io/v3/ip/{qry}"
        else:
            self.debug(f"Querying GreyNoise for Netblock: {qry}")
            params = urllib.parse.urlencode({'query': f"ip:{qry}", 'size': 1000})
            url = f"https://api.greynoise.io/v3/gnql?{params}"

        res = self.sf.fetchUrl(
            url,
            timeout=self.opts["_fetchtimeout"],
            useragent="greynoise-spiderfoot-v1.3.0",
            headers=headers,
        )

        data = self.parseApiResponse(res)
        if not data:
            return None

        if qry_type == "ip":
            return [data]

        records = data.get("data")
        if not isinstance(records, list):
            return None

        return records

    def parseApiResponse(self, res: dict):
        if not res:
            self.error("No response from GreyNoise.")
            return None

        if res['code'] == "404":
            self.debug("GreyNoise has no data for this query.")
            return None

        if res['code'] in ["401", "403"]:
            self.error("GreyNoise API key seems to have been rejected, or your plan does not include this endpoint.")
            self.errorState = True
            return None

        if res['code'] == "429":
            self.error("You have exceeded your GreyNoise usage limits.")
            self.errorState = True
            return None

        # 206: partial content, some fields were restricted by the plan.
        if res['code'] not in ["200", "206"]:
            self.error(f"Unexpected HTTP response code {res['code']} from GreyNoise.")
            return None

        if not res['content']:
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from GreyNoise: {e}")
            return None

        if not isinstance(data, dict):
            return None

        return data

    @staticmethod
    def lastSeenTs(isi):
        last_seen = isi.get("last_seen") or "1970-01-01"
        try:
            return int(datetime.strptime(last_seen[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())
        except ValueError:
            return 0

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "":
            self.error("You enabled sfp_greynoise but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName == "NETBLOCK_OWNER":
            if not self.opts["netblocklookup"]:
                return
            max_netblock = self.opts['maxnetblock']
            if IPNetwork(eventData).prefixlen < max_netblock:
                self.debug(f"Network size bigger than permitted: {IPNetwork(eventData).prefixlen} > {max_netblock}")
                return

        if eventName == "NETBLOCK_MEMBER":
            if not self.opts["subnetlookup"]:
                return
            max_subnet = self.opts['maxsubnet']
            if IPNetwork(eventData).prefixlen < max_subnet:
                self.debug(f"Network size bigger than permitted: {IPNetwork(eventData).prefixlen} > {max_subnet}")
                return

        if eventName == "IP_ADDRESS":
            evtType = "MALICIOUS_IPADDR"
            qryType = "ip"
        elif eventName == "NETBLOCK_OWNER":
            evtType = "MALICIOUS_IPADDR"
            qryType = "netblock"
        elif eventName == "NETBLOCK_MEMBER":
            evtType = "MALICIOUS_AFFILIATE_IPADDR"
            qryType = "netblock"
        elif eventName == "AFFILIATE_IPADDR":
            evtType = "MALICIOUS_AFFILIATE_IPADDR"
            qryType = "ip"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        records = self.queryIP(eventData, qryType)

        if not records:
            return

        age_limit_ts = int(time.time()) - (86400 * self.opts["age_limit_days"])

        for rec in records:
            if not isinstance(rec, dict):
                continue

            isi = rec.get("internet_scanner_intelligence")
            if not isinstance(isi, dict) or not isi.get("found"):
                continue

            ip = rec.get("ip") or eventData

            self.debug(f"Found threat info in GreyNoise: {ip}")

            if self.opts["age_limit_days"] > 0 and self.lastSeenTs(isi) < age_limit_ts:
                self.debug(f"Record [{ip}] found but too old, skipping.")
                continue

            classification = isi.get("classification")

            if qryType == "netblock":
                # Netblock records carry no target metadata, so only hostile ones are worth an event.
                if classification not in self.MALICIOUS_CLASSIFICATIONS:
                    self.debug(f"GreyNoise classifies {ip} as {classification}, not reporting it as malicious.")
                    continue

                # The IP event below comes back to this module; it has been checked already.
                self.results[ip] = True

                # Report the IP address first so the threat event hangs off it.
                ipType = "IP_ADDRESS" if eventName == "NETBLOCK_OWNER" else "AFFILIATE_IPADDR"
                pevent = SpiderFootEvent(ipType, ip, self.__name__, event)
                self.notifyListeners(pevent)
            else:
                pevent = event

            # Only report meta data about the target, not affiliates
            met = isi.get("metadata")
            if isinstance(met, dict) and eventName == "IP_ADDRESS":
                country = met.get("source_country")
                if country and country != "unknown":
                    loc = ", ".join(filter(None, [met.get("source_city"), country]))
                    e = SpiderFootEvent("GEOINFO", loc, self.__name__, pevent)
                    self.notifyListeners(e)

                asn = met.get("asn")
                if asn and asn != "unknown":
                    e = SpiderFootEvent("BGP_AS_MEMBER", str(asn).replace("AS", ""), self.__name__, pevent)
                    self.notifyListeners(e)

                org = met.get("organization")
                if org and org != "unknown":
                    e = SpiderFootEvent("COMPANY_NAME", org, self.__name__, pevent)
                    self.notifyListeners(e)

                os_name = met.get("os")
                if os_name and os_name != "unknown":
                    e = SpiderFootEvent("OPERATING_SYSTEM", os_name, self.__name__, pevent)
                    self.notifyListeners(e)

                e = SpiderFootEvent("RAW_RIR_DATA", json.dumps(rec), self.__name__, pevent)
                self.notifyListeners(e)

            if classification not in self.MALICIOUS_CLASSIFICATIONS:
                self.debug(f"GreyNoise classifies {ip} as {classification}, not reporting it as malicious.")
                continue

            descr =f"GreyNoise - Mass-Scanning IP Detected [{ip}]\n - Classification: {classification}"

            if isi.get("actor") and isi.get("actor") != "unknown":
                descr += f"\n - Actor: {isi.get('actor')}"

            tags = [t.get("name") for t in isi.get("tags") or [] if isinstance(t, dict) and t.get("name")]
            if tags:
                descr += "\n - Scans For Tags: " + ", ".join(tags)

            cves = [c for c in isi.get("cves") or [] if c]
            if cves:
                descr += "\n - Scans For CVEs: " + ", ".join(cves)

            descr += f"\n<SFURL>https://viz.greynoise.io/ip/{ip}</SFURL>"

            e = SpiderFootEvent(evtType, descr, self.__name__, pevent)
            self.notifyListeners(e)

# End of sfp_greynoise class
