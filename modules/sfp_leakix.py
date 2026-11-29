# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_leakix
# Purpose:     Search LeakIX for host data leaks, open ports, software and geoip.
#
# Authors:     <bcoles@gmail.com>
#
# Created:     2020-06-16
# Copyright:   (c) bcoles 2020
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_leakix(SpiderFootPlugin):

    meta = {
        'name': "LeakIX",
        'summary': "Search LeakIX for host data leaks, open ports, software and geoip.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Leaks, Dumps and Breaches"],
        'dataSource': {
            'website': "https://leakix.net/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://docs.leakix.net/docs/api/authentication/",
                "https://docs.leakix.net/docs/api/hostdetails/",
                "https://docs.leakix.net/docs/api/domain/",
                "https://docs.leakix.net/docs/api/l9format/"
            ],
            'apiKeyInstructions': [
                "Visit https://leakix.net/",
                "Register a free account",
                "Visit https://leakix.net/settings/api",
                "Generate an API key and copy it"
            ],
            'favIcon': "https://leakix.net/public/img/favicon.png",
            'logo': "https://leakix.net/public/img/logoleakix-v2.png",
            'description': "LeakIX provides insights into devices and servers that are compromised "
            "and compromised database schemas online.\n"
            "In this scope we inspect found services for weak credentials.",
        }
    }

    # Default options
    opts = {
        'api_key': "",
        'delay': 1,
        "verify": True,
    }

    # Option descriptions
    optdescs = {
        'api_key': "LeakIX API key",
        'delay': 'Delay between requests, in seconds.',
        "verify": "Verify discovered hostnames are valid by checking if they still resolve.",
    }

    results = None
    errorState = False

    # Initialize module and module options
    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in userOpts.keys():
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["IP_ADDRESS", "DOMAIN_NAME"]

    # What events this module produces
    def producedEvents(self):
        return ["RAW_RIR_DATA", "GEOINFO", "TCP_PORT_OPEN",
                "OPERATING_SYSTEM", "SOFTWARE_USED", "WEBSERVER_BANNER",
                "LEAKSITE_CONTENT", "INTERNET_NAME", "INTERNET_NAME_UNRESOLVED",
                "IP_ADDRESS", "IPV6_ADDRESS"]

    # Query host
    # https://docs.leakix.net/docs/api/hostdetails/
    # https://docs.leakix.net/docs/api/domain/
    def queryApi(self, qryType, qry):
        headers = {
            "Accept": "application/json",
            "api-key": self.opts["api_key"]
        }

        res = None
        for _ in range(3):
            res = self.sf.fetchUrl(
                'https://leakix.net/' + qryType + '/' + qry,
                headers=headers,
                timeout=15,
                useragent=self.opts['_useragent']
            )

            time.sleep(self.opts['delay'])

            if not res or res['code'] != '429':
                break

            # LeakIX answers 429 with an x-limited-for header (e.g. "344.24ms")
            # saying how long to wait before the next request.
            wait = self.retryAfter(res.get('headers'))
            if wait is None:
                break
            self.debug(f"Rate-limited by LeakIX, retrying in {wait:.2f}s")
            time.sleep(wait)

        return self.parseApiResponse(res)

    def retryAfter(self, headers):
        """Seconds to wait from LeakIX's x-limited-for header, capped at 10s.

        Args:
            headers (dict): lower-cased response headers

        Returns:
            float: seconds to wait, or None if the header is absent or unparseable
        """
        if not headers:
            return None
        limited_for = headers.get('x-limited-for')
        if not limited_for:
            return None
        limited_for = str(limited_for).strip().lower()
        try:
            if limited_for.endswith('ms'):
                wait = float(limited_for[:-2]) / 1000
            elif limited_for.endswith('s'):
                wait = float(limited_for[:-1])
            else:
                wait = float(limited_for)
        except ValueError:
            return None
        return min(max(wait, 0), 10)

    # Parse API response
    def parseApiResponse(self, res: dict):
        if not res:
            self.error("No response from LeakIX.")
            return None

        if res['code'] == '404':
            self.debug("Host not found")
            return None

        if res['code'] == '401':
            self.error("LeakIX rejected the API key.")
            self.errorState = True
            return None

        if res['code'] == '429':
            self.error("You are being rate-limited by LeakIX")
            self.errorState = True
            return None

        # Catch all non-200 status codes, and presume something went wrong
        if res['code'] != '200':
            self.error("Failed to retrieve content from LeakIX")
            self.errorState = True
            return None

        if res['content'] is None:
            return None

        try:
            return json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")

        return None

    @staticmethod
    def serverBanners(service):
        """Server header values of a LeakIX l9event.

        Args:
            service (dict): l9event

        Returns:
            list: Server header values
        """
        banners = list()
        http = service.get('http')
        headers = http.get('header') if isinstance(http, dict) else None
        # Pre-l9format responses carried {'headers': {'Server': [...]}}
        if not headers:
            headers = service.get('headers')
        if not isinstance(headers, dict):
            return banners
        for k, v in headers.items():
            if str(k).lower() != 'server' or not v:
                continue
            for server in (v if isinstance(v, list) else [v]):
                if server and str(server) not in banners:
                    banners.append(str(server))
        return banners

    @staticmethod
    def software(service):
        """Software details of a LeakIX l9event.

        Args:
            service (dict): l9event

        Returns:
            dict: software name, version and os
        """
        svc = service.get('service')
        software = svc.get('software') if isinstance(svc, dict) else None
        # Pre-l9format responses carried {'software': {...}} at the top level
        if not software:
            software = service.get('software')
        if not isinstance(software, dict):
            return dict()
        return software

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        ports = list()
        hosts = list()
        oses = list()
        softwares = list()
        ips = list()
        banners = list()
        locs = list()
        leaks_seen = list()

        if self.errorState:
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_leakix but did not set an API key!")
            self.errorState = True
            return

        if eventName == "IP_ADDRESS":
            data = self.queryApi("host", eventData)
        elif eventName == "DOMAIN_NAME":
            data = self.queryApi("domain", eventData)
        else:
            return

        # Both lists are null when LeakIX knows nothing about the host.
        if not isinstance(data, dict) or not (data.get("Services") or data.get("Leaks")):
            self.debug("No information found for host " + eventData)
            return

        evt = SpiderFootEvent('RAW_RIR_DATA', json.dumps(data), self.__name__, event)
        self.notifyListeners(evt)

        for service in data.get("Services") or []:
            if not isinstance(service, dict):
                continue

            src = event
            ipevt = event if eventName == "IP_ADDRESS" else None

            hostname = service.get('host')
            if hostname and eventName == "DOMAIN_NAME" and self.getTarget().matches(hostname) and hostname not in hosts:
                if self.opts["verify"] and not self.sf.resolveHost(hostname) and not self.sf.resolveHost6(hostname):
                    self.debug(f"Host {hostname} could not be resolved")
                    evt = SpiderFootEvent("INTERNET_NAME_UNRESOLVED", hostname, self.__name__, event)
                else:
                    evt = SpiderFootEvent("INTERNET_NAME", hostname, self.__name__, event)
                self.notifyListeners(evt)
                src = evt
                hosts.append(hostname)

            ip = service.get('ip')
            if eventName == "IP_ADDRESS":
                ip = eventData
            elif ip and ip not in ips and (self.sf.validIP(ip) or self.sf.validIP6(ip)):
                ip_type = "IP_ADDRESS" if self.sf.validIP(ip) else "IPV6_ADDRESS"
                evt = SpiderFootEvent(ip_type, ip, self.__name__, src)
                self.notifyListeners(evt)
                ips.append(ip)
                ipevt = evt

            port = service.get('port')
            if ip and port and f"{ip}:{port}" not in ports:
                evt = SpiderFootEvent("TCP_PORT_OPEN", f"{ip}:{port}", self.__name__, src)
                self.notifyListeners(evt)
                ports.append(f"{ip}:{port}")

            for server in self.serverBanners(service):
                if server not in banners:
                    evt = SpiderFootEvent('WEBSERVER_BANNER', server, self.__name__, src)
                    self.notifyListeners(evt)
                    banners.append(server)

            geoip = service.get('geoip')
            if isinstance(geoip, dict) and ipevt:
                location = ', '.join([_f for _f in [geoip.get('city_name'), geoip.get('region_name'), geoip.get('country_name')] if _f])
                # GEOINFO should be linked to an IP address
                if location and f"{ipevt.data}:{location}" not in locs:
                    evt = SpiderFootEvent("GEOINFO", location, self.__name__, ipevt)
                    self.notifyListeners(evt)
                    locs.append(f"{ipevt.data}:{location}")

            software = self.software(service)
            software_version = ' '.join([_f for _f in [software.get('name'), software.get('version')] if _f])
            if software_version and software_version not in softwares:
                evt = SpiderFootEvent("SOFTWARE_USED", software_version, self.__name__, src)
                self.notifyListeners(evt)
                softwares.append(software_version)

            os = software.get('os')
            if os and os not in oses:
                evt = SpiderFootEvent('OPERATING_SYSTEM', os, self.__name__, src)
                self.notifyListeners(evt)
                oses.append(os)

        for leak in data.get("Leaks") or []:
            if not isinstance(leak, dict):
                continue

            hostname = leak.get('host')
            web = leak.get('type') == "web" or leak.get('protocol') in ["http", "https"]
            # A web leak on a hostname outside the target usually comes from
            # shared hosting/CDN IPs; discard it.
            if web and hostname and not self.sf.validIP(hostname) and not self.sf.validIP6(hostname) and not self.getTarget().matches(hostname):
                continue

            # l9format puts the leaked content in 'summary'; older responses used 'data'.
            leak_data = leak.get('summary') or leak.get('data')
            if leak_data and leak_data not in leaks_seen:
                evt = SpiderFootEvent("LEAKSITE_CONTENT", leak_data, self.__name__, event)
                self.notifyListeners(evt)
                leaks_seen.append(leak_data)

# End of sfp_leakix class
