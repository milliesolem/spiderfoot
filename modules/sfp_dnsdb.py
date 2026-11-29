# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_dnsdb
# Purpose:     SpiderFoot plug-in that resolves and gets history of domains and IPs
#
# Author:      Filip Aleksić <faleksicdev@gmail.com>
#
# Created:     2020-09-09
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import time

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_dnsdb(SpiderFootPlugin):
    meta = {
        "name": "DNSDB",
        "summary": "Query DomainTools Farsight DNSDB for historical and passive DNS data.",
        'flags': ["apikey"],
        "useCases": ["Passive", "Footprint", "Investigate"],
        "categories": ["Passive DNS"],
        "dataSource": {
            "website": "https://www.domaintools.com/",
            "model": "COMMERCIAL_ONLY",
            "references": [
                "https://docs.domaintools.com/api/dnsdb/",
                "https://docs.domaintools.com/api/dnsdb/streaming-protocol/",
                "https://docs.domaintools.com/api/dnsdb/http-responses/",
                "https://docs.domaintools.com/api/dnsdb/api-reference-v2/",
            ],
            "apiKeyInstructions": [
                "Farsight Security is now part of DomainTools; farsightsecurity.com no longer resolves",
                "Request DNSDB API access (or a trial key) from DomainTools sales at https://www.domaintools.com/",
                "DNSDB API keys are provisioned by DomainTools Enterprise Support",
                "The API key is sent in the X-API-Key header to https://api.dnsdb.info/dnsdb/v2/",
            ],
            "favIcon": "https://cdn.prod.website-files.com/6914bc46af7a937a5c07ee9e/6960391314f6eb2cb38fb099_dt-icon.svg",
            "logo": "https://cdn.prod.website-files.com/6914bc46af7a937a5c07ee9e/6960391314f6eb2cb38fb099_dt-icon.svg",
            "description": "DomainTools Farsight DNSDB is a database of DNS resolution and change data. "
            "Started in 2010 and updated in real-time, DNSDB provides a "
            "history of domains and IP addresses worldwide.",
        },
    }

    opts = {
        "api_key": "",
        "age_limit_days": 0,
        "verify": True,
        "cohostsamedomain": False,
        "maxcohost": 100,
    }

    optdescs = {
        "api_key": "DNSDB API Key.",
        "age_limit_days": "Ignore any DNSDB records older than this many days. 0 = unlimited.",
        "verify": "Verify co-hosts are valid by checking if they still resolve to the shared IP.",
        "cohostsamedomain": "Treat co-hosted sites on the same target domain as co-hosting?",
        "maxcohost": "Stop reporting co-hosted sites after this many are found, as it would likely indicate web hosting.",
    }

    results = None
    errorState = False
    cohostcount = 0

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.cohostcount = 0

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["IP_ADDRESS", "IPV6_ADDRESS", "DOMAIN_NAME"]

    # What events this module produces
    def producedEvents(self):
        return [
            "RAW_RIR_DATA",
            "INTERNET_NAME",
            "INTERNET_NAME_UNRESOLVED",
            "PROVIDER_DNS",
            "DNS_TEXT",
            "PROVIDER_MAIL",
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "CO_HOSTED_SITE",
        ]

    def query(self, endpoint, queryType, query):
        """Run a DNSDB API v2 lookup and return the result objects.

        Results arrive as Streaming API Framing (SAF) JSON lines:
        {"cond":"begin"}, then {"obj":{...}} lines, possibly empty {}
        keep-alives, then a terminating {"cond":"succeeded"|"limited"|"failed"}.

        Args:
            endpoint (str): rrset or rdata
            queryType (str): name or ip
            query (str): value to look up

        Returns:
            list: result objects (the "obj" of each line), or None on error
        """
        if endpoint not in ("rrset", "rdata"):
            self.error(f"Endpoint MUST be rrset or rdata, you sent {endpoint}")
            return None

        if queryType not in ("name", "ip"):
            self.error(f"Query type MUST be name or ip, you sent {queryType}")
            return None

        headers = {"Accept": "application/x-ndjson", "X-API-Key": self.opts["api_key"]}

        res = self.sf.fetchUrl(
            f"https://api.dnsdb.info/dnsdb/v2/lookup/{endpoint}/{queryType}/{query}?swclient=SpiderFoot",
            timeout=30,
            useragent="SpiderFoot",
            headers=headers,
        )

        if res["code"] == "429":
            self.error("You are being rate-limited by DNSDB (quota exceeded)")
            self.errorState = True
            return None

        if res["code"] in ("401", "403"):
            self.error(f"DNSDB rejected the API key (HTTP {res['code']}: {str(res['content'])[:80]})")
            self.errorState = True
            return None

        if res["content"] is None:
            self.info(f"No DNSDB record found for {query}")
            return None

        if res["code"] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from DNSDB for {query}")
            return None

        records = []
        cond = None
        for line in res["content"].strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                frame = json.loads(line)
            except json.JSONDecodeError as e:
                self.error(f"Error processing JSON response from DNSDB: {e}")
                return None

            if not isinstance(frame, dict):
                continue
            if frame.get("cond"):
                cond = frame.get("cond")
            if isinstance(frame.get("obj"), dict):
                records.append(frame["obj"])

        if cond == "failed":
            self.info(f"DNSDB results for {query} may be incomplete: {res['content'].strip().splitlines()[-1]}")
        elif cond not in ("succeeded", "limited"):
            self.info(f"Unexpected DNSDB response for {query}")

        if not records:
            self.info(f"No DNSDB record found for {query}")
            return None

        return records

    @staticmethod
    def rdataValues(record):
        """The Rdata of a result as a list (rrset results carry a list, rdata results a string)."""
        rdata = record.get("rdata")
        if rdata is None:
            return []
        if isinstance(rdata, list):
            return [str(r) for r in rdata]
        return [str(rdata)]

    @staticmethod
    def lastSeen(record):
        """Last time a record was seen, by passive replication or zone file import."""
        return record.get("time_last") or record.get("zone_time_last") or 0

    def isTooOld(self, lastSeen):
        ageLimitTs = int(time.time()) - (86400 * self.opts["age_limit_days"])
        if self.opts["age_limit_days"] > 0 and lastSeen < ageLimitTs:
            self.debug("Record found but too old, skipping.")
            return True
        return False

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "":
            self.error("You enabled sfp_dnsdb but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return
        self.results[eventData] = True

        responseData = set()
        coHosts = set()

        if eventName == "DOMAIN_NAME":
            rrsetRecords = self.query("rrset", "name", eventData)
            if rrsetRecords is None:
                return

            evt = SpiderFootEvent("RAW_RIR_DATA", str(rrsetRecords), self.__name__, event)
            self.notifyListeners(evt)

            for record in rrsetRecords:
                if self.checkForStop():
                    return

                if self.isTooOld(self.lastSeen(record)):
                    continue

                rrtype = record.get("rrtype")
                if rrtype not in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
                    continue

                for data in self.rdataValues(record):
                    data = data.rstrip(".")
                    if data in responseData:
                        continue
                    responseData.add(data)

                    evt = None
                    if rrtype == "A":
                        if not self.sf.validIP(data):
                            self.debug(f"Skipping invalid IP address {data}")
                            continue

                        if self.opts["verify"] and not self.sf.validateIP(eventData, data):
                            self.debug(f"Host {eventData} no longer resolves to {data}")
                            continue

                        evt = SpiderFootEvent("IP_ADDRESS", data, self.__name__, event)
                    elif rrtype == "AAAA":
                        if not self.sf.validIP6(data):
                            self.debug("Skipping invalid IPv6 address " + data)
                            continue

                        if self.opts["verify"] and not self.sf.validateIP(eventData, data):
                            self.debug("Host " + eventData + " no longer resolves to " + data)
                            continue

                        evt = SpiderFootEvent("IPV6_ADDRESS", data, self.__name__, event)
                    elif rrtype == "MX":
                        data = re.sub(r'.*\s+(.*)', r'\1', data).rstrip(".")
                        if not data:
                            continue
                        evt = SpiderFootEvent("PROVIDER_MAIL", data, self.__name__, event)
                    elif rrtype == "NS":
                        evt = SpiderFootEvent("PROVIDER_DNS", data, self.__name__, event)
                    elif rrtype == "TXT":
                        # Multi-string TXT values come back as "part1" "part2"
                        data = re.sub(r'"\s+"', '', data).replace('"', '')
                        evt = SpiderFootEvent("DNS_TEXT", data, self.__name__, event)
                    elif rrtype == "CNAME":
                        if not self.getTarget().matches(data):
                            coHosts.add(data)

                    if evt:
                        self.notifyListeners(evt)

            # Names whose CNAME points at this domain are co-hosted on it.
            rdataRecords = self.query("rdata", "name", eventData)
            if self.errorState:
                return

            if rdataRecords:
                evt = SpiderFootEvent("RAW_RIR_DATA", str(rdataRecords), self.__name__, event)
                self.notifyListeners(evt)

            for record in rdataRecords or []:
                if self.isTooOld(self.lastSeen(record)):
                    continue

                if record.get("rrtype") != "CNAME":
                    continue

                data = str(record.get("rrname", "")).rstrip(".")
                if not data or data in responseData:
                    continue
                responseData.add(data)

                if not self.getTarget().matches(data):
                    coHosts.add(data)

        elif eventName in ("IP_ADDRESS", "IPV6_ADDRESS"):
            rdataRecords = self.query("rdata", "ip", eventData)
            if rdataRecords is None:
                return

            evt = SpiderFootEvent("RAW_RIR_DATA", str(rdataRecords), self.__name__, event)
            self.notifyListeners(evt)

            for record in rdataRecords:
                if self.checkForStop():
                    return

                if self.isTooOld(self.lastSeen(record)):
                    continue

                if record.get("rrtype") not in ("A", "AAAA"):
                    continue

                data = str(record.get("rrname", "")).rstrip(".")
                if not data or data in responseData:
                    continue
                responseData.add(data)

                if not self.getTarget().matches(data):
                    coHosts.add(data)
                    continue

                if self.opts["verify"] and not self.sf.resolveHost(data) and not self.sf.resolveHost6(data):
                    self.debug(f"Host {data} could not be resolved")
                    evt = SpiderFootEvent("INTERNET_NAME_UNRESOLVED", data, self.__name__, event)
                else:
                    evt = SpiderFootEvent("INTERNET_NAME", data, self.__name__, event)
                self.notifyListeners(evt)

        for co in sorted(coHosts):
            if eventName in ("IP_ADDRESS", "IPV6_ADDRESS") and (
                self.opts["verify"] and not self.sf.validateIP(co, eventData)
            ):
                self.debug("Host no longer resolves to our IP.")
                continue

            if not self.opts["cohostsamedomain"]:
                if self.getTarget().matches(co, includeParents=True):
                    self.debug(
                        "Skipping " + co + " because it is on the same domain."
                    )
                    continue

            if self.cohostcount < self.opts["maxcohost"]:
                evt = SpiderFootEvent("CO_HOSTED_SITE", co, self.__name__, event)
                self.notifyListeners(evt)
                self.cohostcount += 1

# End of sfp_dnsdb class
