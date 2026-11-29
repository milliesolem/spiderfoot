# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_onyphe
# Purpose:      SpiderFoot plug-in to check if the IP is included on Onyphe
#               data (threat list, geo-location, pastries, vulnerabilities)
#
# Author:      Filip Aleksić <faleksicdev@gmail.com>
#
# Created:     2020-08-21
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import calendar
import json
import time
from datetime import datetime

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_onyphe(SpiderFootPlugin):

    meta = {
        "name": "Onyphe",
        "summary": "Check Onyphe data (threat list, geo-location, pastries, vulnerabilities)  about a given IP.",
        'flags': ["apikey"],
        "useCases": ["Footprint", "Passive", "Investigate"],
        "categories": ["Reputation Systems"],
        "dataSource": {
            "website": "https://www.onyphe.com/",
            "model": "FREE_AUTH_LIMITED",
            "references": [
                "https://search.onyphe.io/docs/general-apis/simple",
                "https://search.onyphe.io/docs",
            ],
            "apiKeyInstructions": [
                "Visit https://search.onyphe.io/signup",
                "Register a free account",
                "You should receive your API key on your email, or you can get it by yourself following next steps",
                "Go to your account settings https://search.onyphe.io/profile",
                "The API key is listed under 'API Key'",
            ],
            "favIcon": "https://www.onyphe.com/assets/img/logo/favicon-32x32.png",
            "logo": "https://www.onyphe.com/assets/img/logo/Onyphe-Logo-Official-Dark-Theme.svg",
            "description": "ONYPHE is a search engine for open-source "
            "and cyber threat intelligence data collected by crawling "
            "various sources available on the Internet or by listening "
            "to Internet background noise. They make this data available "
            "through API that we use. We check their data to see following "
            "information about the IP: geo-location, does it have some "
            "vulnerabilities, is it on some pastries (PasteBin) and "
            "is it on their threat list",
        },
    }

    opts = {
        "api_key": "",
        "paid_plan": False,
        "max_page": 10,
        "verify": True,
        "age_limit_days": 30,
        "cohostsamedomain": False,
        "maxcohost": 100,
    }
    optdescs = {
        "api_key": "Onyphe access token.",
        "paid_plan": "Are you using paid plan? Paid plan has pagination enabled",
        "max_page": "Maximum number of pages to iterate through. Onyphe has a maximum of 1000 pages (10,000 results). Only matters for paid plans",
        "verify": "Verify identified domains still resolve to the associated specified IP address.",
        "age_limit_days": "Ignore any records older than this many days. 0 = unlimited.",
        "maxcohost": "Stop reporting co-hosted sites after this many are found, as it would likely indicate web hosting.",
        "cohostsamedomain": "Treat co-hosted sites on the same target domain as co-hosting?",
    }

    results = None
    errorState = False
    cohostcount = 0

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.cohostcount = 0

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["IP_ADDRESS", "IPV6_ADDRESS"]

    # What events this module produces
    def producedEvents(self):
        return [
            "GEOINFO",
            "MALICIOUS_IPADDR",
            "LEAKSITE_CONTENT",
            "VULNERABILITY_CVE_CRITICAL",
            "VULNERABILITY_CVE_HIGH",
            "VULNERABILITY_CVE_MEDIUM",
            "VULNERABILITY_CVE_LOW",
            "VULNERABILITY_GENERAL",
            "RAW_RIR_DATA",
            "INTERNET_NAME",
            "INTERNET_NAME_UNRESOLVED",
            "DOMAIN_NAME",
            "CO_HOSTED_SITE",
            "PHYSICAL_COORDINATES",
        ]

    def query(self, endpoint, ip, page=1):
        """Query one category of the ONYPHE Simple API v2 for an IP address.

        Args:
            endpoint (str): category (geoloc, pastries, threatlist, vulnscan)
            ip (str): IPv4 or IPv6 address
            page (int): result page

        Returns:
            list: one response dict per page fetched
        """
        retarr = list()

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"bearer {self.opts['api_key']}",
        }
        url = f"https://www.onyphe.io/api/v2/simple/{endpoint}/{ip}?page={page}"
        res = self.sf.fetchUrl(
            url,
            timeout=self.opts["_fetchtimeout"],
            useragent=self.opts["_useragent"],
            headers=headers,
        )

        if res["code"] == "429":
            self.error("Reaching rate limit on Onyphe API")
            self.errorState = True
            return None

        if res["code"] in ["401", "403"]:
            self.error("Onyphe rejected the API key or the account has no access")
            self.errorState = True
            return None

        if not res["content"]:
            self.info(f"No Onyphe {endpoint} data found for {ip}")
            return None

        try:
            info = json.loads(res["content"])
        except Exception as e:
            self.debug(f"{e.__class__} {res['code']} {res['content']}")
            self.error("Error processing JSON response from Onyphe.")
            return None

        if not isinstance(info, dict):
            self.error("Unexpected response from Onyphe.")
            return None

        if info.get("status") == "nok":
            text = info.get("text", "")
            self.error(f"Unexpected error happened while requesting data from Onyphe. Error message: {text}")
            # Key problems (HTTP 400 "No API key given", "Invalid API key format")
            # affect every request; other errors only this category.
            if res["code"] == "400" or "api key" in str(text).lower():
                self.errorState = True
            return None

        if not info.get("results"):
            self.info(f"No Onyphe {endpoint} data found for {ip}")
            return None

        retarr.append(info)

        # Go through other pages if user has paid plan
        if not self.opts["paid_plan"]:
            return retarr

        try:
            current_page = int(info.get("page", page))
            max_page = int(info.get("max_page", current_page))
        except (TypeError, ValueError):
            self.error(f"Unexpected value for page in response from Onyphe, url: {url}")
            return retarr

        if max_page <= current_page:
            return retarr

        if current_page + 1 > self.opts["max_page"]:
            self.info("Maximum number of pages from options for Onyphe reached.")
            return retarr

        response = self.query(endpoint, ip, current_page + 1)
        if response:
            retarr.extend(response)

        return retarr

    def emitLocationEvent(self, location, eventData, event):
        if location is None:
            return
        self.info(f"Found location for {eventData}: {location}")

        evt = SpiderFootEvent("PHYSICAL_COORDINATES", location, self.__name__, event)
        self.notifyListeners(evt)

    def emitDomainData(self, response, eventData, event):
        domains = set()
        if response.get("domain") is not None and isinstance(
            response['domain'], list
        ):
            for dom in response['domain']:
                domains.add(dom)

        if response.get("subdomains") is not None and isinstance(
            response["subdomains"], list
        ):
            for subDomain in response["subdomains"]:
                domains.add(subDomain)

        for domain in sorted(domains):
            if self.getTarget().matches(domain):
                if self.opts['verify'] and not self.sf.resolveHost(domain) and not self.sf.resolveHost6(domain):
                    evt = SpiderFootEvent('INTERNET_NAME_UNRESOLVED', domain, self.__name__, event)
                else:
                    evt = SpiderFootEvent('INTERNET_NAME', domain, self.__name__, event)
                self.notifyListeners(evt)

                if self.sf.isDomain(domain, self.opts['_internettlds']):
                    evt = SpiderFootEvent('DOMAIN_NAME', domain, self.__name__, event)
                    self.notifyListeners(evt)
                continue

            if self.cohostcount < self.opts['maxcohost']:
                if self.opts["verify"] and not self.sf.validateIP(domain, eventData):
                    self.debug("Host no longer resolves to our IP.")
                    continue

                if not self.opts["cohostsamedomain"] and self.getTarget().matches(domain, includeParents=True):
                    self.debug(f"Skipping {domain} because it is on the same domain.")
                    continue

                evt = SpiderFootEvent("CO_HOSTED_SITE", domain, self.__name__, event)
                self.notifyListeners(evt)
                self.cohostcount += 1

    def isFreshEnough(self, result):
        limit = self.opts["age_limit_days"]
        if limit <= 0:
            return True

        timestamp = result.get("@timestamp")
        if timestamp is None:
            self.debug("Record doesn't have timestamp defined")
            return False

        last_dt = None
        for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
            try:
                last_dt = datetime.strptime(timestamp, fmt)
                break
            except (TypeError, ValueError):
                continue

        if last_dt is None:
            self.debug(f"Could not parse record timestamp {timestamp}")
            return False

        last_ts = calendar.timegm(last_dt.timetuple())
        age_limit_ts = int(time.time()) - (86400 * limit)

        if last_ts < age_limit_ts:
            self.debug("Record found but too old, skipping.")
            return False

        return True

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        sentData = set()

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "":
            self.error("You enabled sfp_onyphe, but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug("Skipping " + eventData + " as already mapped.")
            return

        self.results[eventData] = True

        geoLocDataArr = self.query("geoloc", eventData)

        if self.errorState:
            return

        if geoLocDataArr is not None:
            evt = SpiderFootEvent(
                "RAW_RIR_DATA", str(geoLocDataArr), self.__name__, event
            )
            self.notifyListeners(evt)

            for geoLocData in geoLocDataArr:
                if self.checkForStop():
                    return

                for result in geoLocData["results"]:
                    if not isinstance(result, dict):
                        continue

                    if not self.isFreshEnough(result):
                        continue

                    self.emitDomainData(result, eventData, event)

                    location = ", ".join(
                        [
                            _f
                            for _f in [
                                result.get("city"),
                                result.get("country_name") or result.get("country"),
                            ]
                            if _f
                        ]
                    )

                    if location and location not in sentData:
                        self.info("Found GeoIP for " + eventData + ": " + location)
                        sentData.add(location)
                        evt = SpiderFootEvent("GEOINFO", location, self.__name__, event)
                        self.notifyListeners(evt)

                    coordinates = result.get("location")
                    if not coordinates:
                        continue

                    if coordinates in sentData:
                        self.debug(f"Skipping {coordinates}, already sent")
                        continue
                    sentData.add(coordinates)

                    self.emitLocationEvent(coordinates, eventData, event)

        pastriesDataArr = self.query("pastries", eventData)

        if self.errorState:
            return

        if pastriesDataArr is not None:
            evt = SpiderFootEvent(
                "RAW_RIR_DATA", str(pastriesDataArr), self.__name__, event
            )
            self.notifyListeners(evt)

            for pastriesData in pastriesDataArr:
                if self.checkForStop():
                    return

                for result in pastriesData["results"]:
                    if not isinstance(result, dict):
                        continue

                    pastry = result.get("content")
                    if pastry is None:
                        continue

                    # Check age first so a stale copy does not hide a fresh one.
                    if not self.isFreshEnough(result):
                        continue

                    if pastry in sentData:
                        self.debug(f"Skipping {pastry}, already sent")
                        continue
                    sentData.add(pastry)

                    evt = SpiderFootEvent(
                        "LEAKSITE_CONTENT", pastry, self.__name__, event
                    )
                    self.notifyListeners(evt)

        threatListDataArr = self.query("threatlist", eventData)

        if self.errorState:
            return

        if threatListDataArr is not None:
            evt = SpiderFootEvent(
                "RAW_RIR_DATA", str(threatListDataArr), self.__name__, event
            )
            self.notifyListeners(evt)

            for threatListData in threatListDataArr:
                if self.checkForStop():
                    return

                for result in threatListData["results"]:
                    if not isinstance(result, dict):
                        continue

                    threatList = result.get("threatlist")

                    if threatList is None:
                        continue

                    # Check age first so a stale row does not hide a fresh one.
                    if not self.isFreshEnough(result):
                        continue

                    if threatList in sentData:
                        self.debug(f"Skipping {threatList}, already sent")
                        continue
                    sentData.add(threatList)

                    evt = SpiderFootEvent(
                        "MALICIOUS_IPADDR",
                        f"ONYPHE - {threatList} [{eventData}]",
                        self.__name__,
                        event,
                    )
                    self.notifyListeners(evt)

        vulnerabilityDataArr = self.query("vulnscan", eventData)

        if self.errorState:
            return

        if vulnerabilityDataArr is not None:
            evt = SpiderFootEvent(
                "RAW_RIR_DATA", str(vulnerabilityDataArr), self.__name__, event
            )
            self.notifyListeners(evt)

            for vulnerabilityData in vulnerabilityDataArr:
                if self.checkForStop():
                    return

                for result in vulnerabilityData["results"]:
                    if not isinstance(result, dict):
                        continue

                    if not self.isFreshEnough(result):
                        continue

                    cves = result.get("cve")

                    if not cves:
                        continue

                    if isinstance(cves, str):
                        cves = [cves]

                    for cve in cves:
                        if not cve:
                            continue

                        if cve in sentData:
                            continue
                        sentData.add(cve)

                        etype, cvetext = self.sf.cveInfo(cve)
                        evt = SpiderFootEvent(
                            etype,
                            cvetext,
                            self.__name__,
                            event,
                        )
                        self.notifyListeners(evt)

# End of sfp_onyphe class
