# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_securitytrails
# Purpose:      Query securitytrails using their API
#
# Author:      Steve Micallef
#
# Created:     01/02/2017
# Copyright:   (c) Steve Micallef 2017
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time

from netaddr import IPAddress, IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_securitytrails(SpiderFootPlugin):

    meta = {
        'name': "SecurityTrails",
        'summary': "Obtain Passive DNS and other information from SecurityTrails",
        'flags': ["apikey"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://securitytrails.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://docs.securitytrails.com/docs/overview",
                "https://docs.securitytrails.com/docs/authentication",
                "https://docs.securitytrails.com/reference/list-subdomains-old-1",
                "https://docs.securitytrails.com/reference/search-old-1"
            ],
            'apiKeyInstructions': [
                "Visit https://securitytrails.com",
                "Register a free account",
                "Navigate to https://securitytrails.com/app/account/credentials",
                "The API key is listed under 'API Key'"
            ],
            'favIcon': "https://securitytrails.com/user/themes/lego/favicon/apple-touch-icon.png",
            'logo': "https://securitytrails.com/user/themes/lego/favicon/apple-touch-icon.png",
            'description': "Data for Security companies, researchers and teams. Fast, always up API that "
            "allows you to access current and historical data. "
            "The API is paid via a simple pricing structure that allows you to embed our data into your applications.\n"
            "Search nearly 3 billion historical and current WHOIS data and WHOIS changes.",
        }
    }

    # Default options
    opts = {
        "api_key": "",
        "verify": True,
        "cohostsamedomain": False,
        'maxcohost': 100,
        'max_pages': 10
    }

    # Option descriptions
    optdescs = {
        "api_key": "SecurityTrails API key.",
        "verify": "Verify co-hosts are valid by checking if they still resolve to the shared IP.",
        "cohostsamedomain": "Treat co-hosted sites on the same target domain as co-hosting?",
        'maxcohost': "Stop reporting co-hosted sites after this many are found, as it would likely indicate web hosting.",
        'max_pages': "Maximum number of pages of search results (100 records each) to fetch per IP address, netblock or e-mail address."
    }

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    errorState = False
    searchDisabled = False
    cohostcount = 0

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.cohostcount = 0
        self.errorState = False
        self.searchDisabled = False

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["IP_ADDRESS", "IPV6_ADDRESS", "DOMAIN_NAME",
                "EMAILADDR", "NETBLOCK_OWNER"]

    # What events this module produces
    def producedEvents(self):
        return ["CO_HOSTED_SITE",
                "DOMAIN_NAME", "AFFILIATE_DOMAIN_NAME",
                "INTERNET_NAME", "AFFILIATE_INTERNET_NAME",
                "PROVIDER_HOSTING"]

    def parseApiResponse(self, res: dict, search: bool = False):
        if not res:
            self.error("No response from SecurityTrails.")
            return None

        # Unauthenticated requests get a plain text "Please check user credentials"
        if res['code'] == "401":
            self.error("SecurityTrails API key seems to have been rejected.")
            self.errorState = True
            return None

        if res['code'] == "403":
            if search:
                # Domain search may not be part of the plan; subdomain lookups still work.
                self.error("SecurityTrails domain search is not available to this API key; skipping IP and e-mail lookups.")
                self.searchDisabled = True
            else:
                self.error("SecurityTrails API key is not permitted to use this endpoint.")
                self.errorState = True
            return None

        if res['code'] == "429":
            self.error("You are being rate-limited by SecurityTrails, or you have exceeded usage limits for the month.")
            self.errorState = True
            return None

        if res['content'] is None:
            self.info("No SecurityTrails info found")
            return None

        try:
            info = json.loads(res['content'])
        except Exception as e:
            self.error("Error processing JSON response from SecurityTrails: " + str(e))
            return None

        if not isinstance(info, dict):
            self.error("Unexpected response from SecurityTrails.")
            return None

        if res['code'] != "200":
            # {"message": "The requested domain has invalid characters"}
            self.error(f"SecurityTrails returned HTTP {res['code']}: {info.get('message')}")
            return None

        return info

    # Search SecurityTrails
    def query(self, qry, querytype):
        headers = {
            'APIKEY': self.opts['api_key'],
            'Accept': 'application/json'
        }

        if querytype == "domain":
            res = self.sf.fetchUrl(f"https://api.securitytrails.com/v1/domain/{qry}/subdomains",
                                   timeout=self.opts['_fetchtimeout'],
                                   useragent="SpiderFoot", headers=headers)
            info = self.parseApiResponse(res)
            if not info:
                return None
            subdomains = info.get('subdomains')
            if not isinstance(subdomains, list):
                return None
            return subdomains

        # Search Domain (filter): POST /v1/domains/list, 100 records per page
        if self.searchDisabled:
            return None

        headers['Content-Type'] = 'application/json'
        request = json.dumps({"filter": {querytype: qry}})

        records = list()
        page = 1
        while page <= int(self.opts['max_pages']):
            if self.checkForStop() or self.errorState:
                break

            if page > 1:
                # Avoid throttling
                time.sleep(1)

            res = self.sf.fetchUrl(f"https://api.securitytrails.com/v1/domains/list?page={page}",
                                   timeout=self.opts['_fetchtimeout'],
                                   useragent="SpiderFoot", headers=headers,
                                   postData=request)
            info = self.parseApiResponse(res, search=True)
            if not info:
                break

            page_records = info.get('records')
            if not isinstance(page_records, list) or not page_records:
                break

            records.extend(page_records)

            if len(records) >= int(info.get('record_count') or 0) or len(page_records) < 100:
                break

            page += 1

        return records

    @staticmethod
    def recordHost(record):
        # Records name the host in "domain"; older responses used "hostname" / "host"
        for field in ['hostname', 'host', 'domain']:
            if isinstance(record.get(field), str) and record.get(field):
                return record.get(field)
        return None

    @staticmethod
    def recordProviders(record):
        providers = record.get('host_providers') or record.get('host_provider') or list()
        if isinstance(providers, str):
            return [providers]
        return [p for p in providers if p]

    def hostResolvesTo(self, host, address):
        if "/" not in address:
            return self.sf.validateIP(host, address)

        try:
            net = IPNetwork(address)
        except Exception:
            return False

        if net.version == 6:
            addrs = self.sf.resolveHost6(host)
        else:
            addrs = self.sf.resolveHost(host)

        for addr in addrs or list():
            try:
                if IPAddress(addr) in net:
                    return True
            except Exception:
                continue

        return False

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_securitytrails but did not set an API key!")
            self.errorState = True
            return

        # Don't look up stuff twice
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName in ["IP_ADDRESS", "IPV6_ADDRESS", "NETBLOCK_OWNER"]:
            ip = eventData
            if eventName == "IPV6_ADDRESS" or ":" in ip:
                rec = self.query(ip, "ipv6")
            else:
                rec = self.query(ip, "ipv4")

            myres = list()
            hosters = list()
            for r in rec or list():
                if not isinstance(r, dict):
                    continue

                for dat in self.recordProviders(r):
                    if dat in hosters:
                        continue
                    e = SpiderFootEvent("PROVIDER_HOSTING", dat,
                                        self.__name__, event)
                    self.notifyListeners(e)
                    hosters.append(dat)

                if self.cohostcount >= self.opts['maxcohost']:
                    continue

                h = self.recordHost(r)
                if not h:
                    continue

                h = h.lower()
                if h in myres or h == ip:
                    continue

                if not self.opts['cohostsamedomain']:
                    if self.getTarget().matches(h, includeParents=True):
                        self.debug("Skipping " + h + " because it is on the same domain.")
                        continue

                if self.opts['verify'] and not self.hostResolvesTo(h, ip):
                    self.debug("Host " + h + " no longer resolves to our IP.")
                    continue

                myres.append(h)
                e = SpiderFootEvent("CO_HOSTED_SITE", h, self.__name__, event)
                self.notifyListeners(e)
                self.cohostcount += 1

        if eventName in ["EMAILADDR"]:
            email = eventData
            rec = self.query(email, "whois_email")
            myres = list()
            for r in rec or list():
                if not isinstance(r, dict):
                    continue

                h = self.recordHost(r)
                if not h:
                    continue

                h = h.lower()
                if h in myres:
                    continue
                myres.append(h)

                # Domains registered with the address may include the target itself
                if self.getTarget().matches(h, includeChildren=True, includeParents=True):
                    host_type, domain_type = "INTERNET_NAME", "DOMAIN_NAME"
                else:
                    host_type, domain_type = "AFFILIATE_INTERNET_NAME", "AFFILIATE_DOMAIN_NAME"

                e = SpiderFootEvent(host_type, h, self.__name__, event)
                self.notifyListeners(e)

                if self.sf.isDomain(h, self.opts['_internettlds']):
                    evt = SpiderFootEvent(domain_type, h, self.__name__, event)
                    self.notifyListeners(evt)

        if eventName in ["DOMAIN_NAME"]:
            domain = eventData
            rec = self.query(domain, "domain")
            myres = list()
            for h in rec or list():
                if not isinstance(h, str) or not h.strip():
                    continue
                h = h.strip().lower()
                if h in myres:
                    continue
                myres.append(h)
                e = SpiderFootEvent("INTERNET_NAME", h + "." + domain,
                                    self.__name__, event)
                self.notifyListeners(e)

# End of sfp_securitytrails class
