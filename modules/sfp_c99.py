# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_c99
# Purpose:      SpiderFoot plug-in that queries c99 API
#
# Author:      Filip Aleksić <faleksicdev@gmail.com>
#
# Created:     2020-08-27
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_c99(SpiderFootPlugin):
    meta = {
        "name": "C99",
        "summary": "Queries the C99 API which offers various data (geo location, proxy detection, phone lookup, etc).",
        'flags': ["apikey"],
        "useCases": ["Footprint", "Passive", "Investigate"],
        "categories": ["Search Engines"],
        "dataSource": {
            "website": "https://api.c99.nl/",
            "model": "COMMERCIAL_ONLY",
            "references": [
                "https://api.c99.nl/api_overview",
                "https://api.c99.nl/documentation",
                "https://api.c99.nl/faq"
            ],
            "apiKeyInstructions": [
                "Visit https://api.c99.nl/shop",
                "Choose the monthly or yearly plan and enter your e-mail address",
                "Complete the checkout",
                "You will receive your API key by email.",
            ],
            "favIcon": "https://api.c99.nl/favicon.ico",
            "logo": "https://api.c99.nl/assets/images/logo.png",
            "description": "C99 API service is versatile source of information. "
            "They offer over 30 different APIs of which 6 are integrated in this module. "
            "APIs that are integrated are subdomain finder, phone lookup, "
            "firewall technology WAF detector, IP to domains, IP geo location and proxy detector.",
        },
    }

    opts = {
        "api_key": "",
        "verify": True,
        "cohostsamedomain": False,
        "maxcohost": 100,
    }

    optdescs = {
        "api_key": "C99 API Key.",
        "verify": "Verify identified domains still resolve to the associated specified IP address.",
        "maxcohost": "Stop reporting co-hosted sites after this many are found, as it would likely indicate web hosting.",
        "cohostsamedomain": "Treat co-hosted sites on the same target domain as co-hosting?",
    }

    results = None
    errorState = False
    cohostcount = 0

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.cohostcount = 0
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "DOMAIN_NAME",
            "PHONE_NUMBER",
            "IP_ADDRESS",
        ]

    def producedEvents(self):
        return [
            "RAW_RIR_DATA",
            "GEOINFO",
            "INTERNET_NAME",
            "INTERNET_NAME_UNRESOLVED",
            "DOMAIN_NAME",
            "PROVIDER_TELCO",
            "PHYSICAL_COORDINATES",
            "WEBSERVER_TECHNOLOGY",
            "PROVIDER_HOSTING",
            "CO_HOSTED_SITE"
        ]

    def query(self, path, queryParam, queryData):
        params = urllib.parse.urlencode({queryParam: queryData})

        # The key may also be passed as ?key=, but the header keeps it out of URLs and logs.
        res = self.sf.fetchUrl(
            f"https://api.c99.nl/{path}?{params}&json",
            timeout=self.opts["_fetchtimeout"],
            useragent="SpiderFoot",
            headers={"X-Api-Key": self.opts["api_key"]},
        )

        return self.parseApiResponse(res, path, queryData)

    def parseApiResponse(self, res: dict, path: str = None, queryData: str = None):
        if not res:
            self.error("No response from C99 API")
            return None

        if res["code"] == "429":
            self.error("Reaching rate limit on C99 API")
            self.errorState = True
            return None

        if res["code"] in ["401", "403"]:
            self.error("Invalid API key on C99 API")
            self.errorState = True
            return None

        if res["content"] is None:
            self.info(f"No C99 info found for {queryData}")
            return None

        try:
            info = json.loads(res["content"])
        except Exception as e:
            self.error(f"Error processing response from C99: {e}")
            return None

        if not isinstance(info, dict):
            self.error("Unexpected response from C99")
            return None

        if info.get('success', False):
            return info

        # Failures come back as {"success": false, "error": "..."}, usually with HTTP 200
        message = str(info.get('error', ''))

        if res["code"] == "404":
            # "API endpoint not found or temporarily unavailable for maintenance."
            self.error(f"C99 API endpoint {path} is unavailable: {message}")
            return None

        if 'key' in message.lower():
            # "API key does not exist.", expired or blocked keys
            self.error(f"C99 rejected the API key: {message}")
            self.errorState = True
            return None

        self.debug(f"C99 {path} returned no result for {queryData}: {message}")
        return None

    def emitRawRirData(self, data, event):
        evt = SpiderFootEvent("RAW_RIR_DATA", str(data), self.__name__, event)
        self.notifyListeners(evt)

    @staticmethod
    def location(*parts):
        return ", ".join([str(p) for p in parts if p and str(p).lower() != "unknown"])

    def emitPhoneData(self, phoneData, event):
        provider = phoneData.get("provider")
        carrier = phoneData.get("carrier")
        countryName = phoneData.get("country_name")
        found = False

        telco = carrier or provider
        if telco:
            evt = SpiderFootEvent("PROVIDER_TELCO", telco, self.__name__, event)
            self.notifyListeners(evt)
            found = True

        location = self.location(phoneData.get("city"), phoneData.get("region"), countryName)
        if location:
            evt = SpiderFootEvent("GEOINFO", location, self.__name__, event)
            self.notifyListeners(evt)
            found = True

        if found:
            self.emitRawRirData(phoneData, event)

    def emitSubDomainData(self, subDomainData, event):
        found = False

        for subDomainElem in subDomainData:
            if self.checkForStop():
                return

            if not isinstance(subDomainElem, dict):
                continue

            subDomain = str(subDomainElem.get("subdomain") or "").strip().lower()

            if subDomain:
                self.emitHostname(subDomain, event)
                found = True

        if found:
            self.emitRawRirData(subDomainData, event)

    def emitIpToDomainsData(self, data, event):
        # Domains are listed under "data"; older responses used "domains"
        domains = data.get("data")
        if domains is None:
            domains = data.get("domains")
        found = False

        if isinstance(domains, list):
            for domain in domains:
                if self.checkForStop():
                    return

                if not isinstance(domain, str):
                    continue

                domain = domain.strip().lower()
                if domain:
                    self.emitHostname(domain, event)
                    found = True

        if found:
            self.emitRawRirData(data, event)

    def emitProxyDetectionData(self, data, event):
        isProxy = data.get("proxy")

        if isProxy:
            evt = SpiderFootEvent(
                "WEBSERVER_TECHNOLOGY",
                f"Server is proxy: {isProxy}",
                self.__name__,
                event,
            )
            self.notifyListeners(evt)
            self.emitRawRirData(data, event)

    def emitGeoIPData(self, data, event):
        found = False

        hostName = str(data.get("hostname") or "").strip().lower()
        if hostName:
            self.emitHostname(hostName, event)
            found = True

        record = data.get("records")

        if isinstance(record, dict):
            country = record.get("country_name")
            region = record.get("region")
            if isinstance(region, dict):
                region = region.get("name")
            city = record.get("city")
            latitude = record.get("latitude")
            longitude = record.get("longitude")
            provider = record.get("isp")

            if provider:
                evt = SpiderFootEvent(
                    "PROVIDER_HOSTING",
                    provider,
                    self.__name__,
                    event,
                )
                self.notifyListeners(evt)
                found = True

            if latitude and longitude:
                evt = SpiderFootEvent(
                    "PHYSICAL_COORDINATES",
                    f"{latitude}, {longitude}",
                    self.__name__,
                    event,
                )
                self.notifyListeners(evt)
                found = True

            location = self.location(city, region, country)
            if location:
                evt = SpiderFootEvent(
                    "GEOINFO",
                    location,
                    self.__name__,
                    event,
                )
                self.notifyListeners(evt)
                found = True

        if found:
            self.emitRawRirData(data, event)

    @staticmethod
    def isNoFirewall(result):
        # The endpoint returns "the detected firewall or a confirmation of none"
        text = str(result).strip().lower()
        if text in ["", "none", "no", "false", "unknown", "n/a"]:
            return True
        return text.startswith(("no ", "not ", "nothing")) or "not detected" in text

    def emitWafDetectorData(self, data, event):
        firewall = data.get("result")

        if firewall and not self.isNoFirewall(firewall):
            evt = SpiderFootEvent(
                "WEBSERVER_TECHNOLOGY",
                f"Firewall detected: {firewall}",
                self.__name__,
                event,
            )
            self.notifyListeners(evt)
            self.emitRawRirData(data, event)

    def emitHostname(self, data, event):
        if not self.sf.validHost(data, self.opts['_internettlds']):
            return

        # ip2domains lists tens of thousands of names for shared IPs. Once
        # enough co-hosts are reported, skip their DNS lookups altogether.
        if self.cohostcount >= self.opts['maxcohost'] and not self.getTarget().matches(data):
            return

        if self.opts["verify"] and not self.sf.resolveHost(data) and not self.sf.resolveHost6(data):
            self.debug(f"Host {data} could not be resolved.")
            if self.getTarget().matches(data):
                evt = SpiderFootEvent("INTERNET_NAME_UNRESOLVED", data, self.__name__, event)
                self.notifyListeners(evt)
            return

        if self.getTarget().matches(data):
            evt = SpiderFootEvent('INTERNET_NAME', data, self.__name__, event)
            self.notifyListeners(evt)
            if self.sf.isDomain(data, self.opts['_internettlds']):
                evt = SpiderFootEvent('DOMAIN_NAME', data, self.__name__, event)
                self.notifyListeners(evt)
            return

        if self.cohostcount < self.opts['maxcohost']:
            if self.opts["verify"] and not self.sf.validateIP(data, event.data):
                self.debug("Host no longer resolves to our IP.")
                return

            if not self.opts["cohostsamedomain"]:
                if self.getTarget().matches(data, includeParents=True):
                    self.debug(
                        f"Skipping {data} because it is on the same domain."
                    )
                    return

            if self.cohostcount < self.opts["maxcohost"]:
                evt = SpiderFootEvent("CO_HOSTED_SITE", data, self.__name__, event)
                self.notifyListeners(evt)
                self.cohostcount += 1

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        # Once we are in this state, return immediately.
        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "":
            self.error("You enabled sfp_c99, but did not set an API key!")
            self.errorState = True
            return

        # Don't look up stuff twice
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName == "PHONE_NUMBER":
            phoneData = self.query("phonelookup", "number", eventData)
            phoneData = phoneData.get("details") if phoneData else None

            if isinstance(phoneData, dict):
                self.emitPhoneData(phoneData, event)

        if eventName == "DOMAIN_NAME":
            subDomainData = self.query("subdomainfinder", "domain", eventData)
            subDomainData = (
                subDomainData.get("subdomains") if subDomainData is not None else None
            )

            if isinstance(subDomainData, list):
                self.emitSubDomainData(subDomainData, event)

            if self.errorState:
                return

            wafDetectorData = self.query("firewalldetector", "url", eventData)

            if wafDetectorData:
                self.emitWafDetectorData(wafDetectorData, event)

        if eventName == "IP_ADDRESS":
            ipToDomainsData = self.query("ip2domains", "ip", eventData)

            if ipToDomainsData:
                self.emitIpToDomainsData(ipToDomainsData, event)

            if self.errorState:
                return

            proxyDetectionData = self.query("proxydetector", "ip", eventData)

            if proxyDetectionData:
                self.emitProxyDetectionData(proxyDetectionData, event)

            if self.errorState:
                return

            geoIPData = self.query("geoip", "host", eventData)

            if geoIPData:
                self.emitGeoIPData(geoIPData, event)


# End of sfp_c99 class
