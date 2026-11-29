# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_censys
# Purpose:     Query the Censys Platform API for host information
#
# Author:      Steve Micallef
#
# Created:     01/02/2017
# Copyright:   (c) Steve Micallef 2017
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse
from datetime import datetime, timezone

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_censys(SpiderFootPlugin):

    meta = {
        'name': "Censys",
        'summary': "Obtain host information from the Censys Platform.",
        'flags': ["apikey"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://censys.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://docs.censys.com/reference/get-started",
                "https://docs.censys.com/reference/v3-globaldata-asset-host",
                "https://docs.censys.com/docs/platform-api-transition-guide",
                "https://docs.censys.com/docs/platform-host-dataset",
            ],
            'apiKeyInstructions': [
                "Visit https://platform.censys.io/ and register a free account",
                "Navigate to https://accounts.censys.io/settings/personal-access-tokens",
                "Create a Personal Access Token and copy it",
                "Free accounts can only use the host, certificate and web property lookup endpoints and spend credits per lookup",
                "Starter, Search and Core organizations also copy the organization ID shown on the same page"
            ],
            'favIcon': "https://censys.com/favicon.ico",
            'logo': "https://censys.com/wp-content/uploads/Censys-Primary-logo-White.png",
            'description': "Discover exposures and other common entry points for attackers.\n"
            "Censys scans the entire internet constantly, including obscure ports. "
            "We use a combination of banner grabs and deep protocol handshakes "
            "to provide industry-leading visibility and an accurate depiction of what is live on the internet.",
        }
    }

    opts = {
        "censys_api_key": "",
        "censys_organization_id": "",
        'delay': 3,
        'netblocklookup': True,
        'maxnetblock': 24,
        'maxv6netblock': 120,
        "age_limit_days": 90,
    }

    optdescs = {
        "censys_api_key": "Censys Platform Personal Access Token.",
        "censys_organization_id": "Censys organization ID (optional). Leave empty to use the free credits of the token's own account.",
        'delay': 'Delay between requests, in seconds.',
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible blacklisted hosts on the same target subdomain/domain? Each IP is one host lookup and costs one Censys credit (free accounts get 100 a month).",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'maxv6netblock': "If looking up owned netblocks, the maximum IPv6 netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        "age_limit_days": "Ignore services last scanned more than this many days ago. 0 = unlimited.",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "NETBLOCK_OWNER",
            "NETBLOCKV6_OWNER",
        ]

    def producedEvents(self):
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "BGP_AS_MEMBER",
            "UDP_PORT_OPEN",
            "TCP_PORT_OPEN",
            "TCP_PORT_OPEN_BANNER",
            "OPERATING_SYSTEM",
            "SOFTWARE_USED",
            "WEBSERVER_HTTPHEADERS",
            "NETBLOCK_MEMBER",
            "NETBLOCKV6_MEMBER",
            "GEOINFO",
            "RAW_RIR_DATA"
        ]

    def queryHosts(self, qry):
        """Look up a single host on the Censys Platform.

        Args:
            qry (str): IPv4 or IPv6 address

        Returns:
            dict: the host resource, or None
        """
        headers = {
            'Authorization': f"Bearer {self.opts['censys_api_key']}",
            'Accept': "application/vnd.censys.api.v3.host.v1+json",
        }

        url = f"https://api.platform.censys.io/v3/global/asset/host/{urllib.parse.quote(qry, safe=':')}"
        if self.opts['censys_organization_id']:
            url += "?" + urllib.parse.urlencode({'organization_id': self.opts['censys_organization_id']})

        res = self.sf.fetchUrl(
            url,
            timeout=self.opts['_fetchtimeout'],
            useragent="SpiderFoot",
            headers=headers
        )

        # Rate limits depend on the plan and are shown on the Personal Access Tokens page.
        time.sleep(self.opts['delay'])

        data = self.parseApiResponse(res)
        if not data:
            return None

        result = data.get('result')
        if not isinstance(result, dict):
            self.info(f"Censys returned no result for {qry}")
            return None

        resource = result.get('resource')
        if not isinstance(resource, dict):
            return None

        return resource

    def parseApiResponse(self, res: dict):
        if not res:
            self.error("No response from Censys.")
            return None

        if res['code'] == "400":
            self.error("Invalid request.")
            return None

        if res['code'] == "404":
            self.info('Censys returned no results')
            return None

        if res['code'] == "422":
            self.info(f"Censys rejected the input: {res['content']}")
            return None

        if res['code'] == "401":
            self.error("Invalid Censys Personal Access Token.")
            self.errorState = True
            return None

        if res['code'] in ["402", "403"]:
            self.error(f"Censys refused the request (HTTP {res['code']}): out of credits or no access to this data.")
            self.errorState = True
            return None

        if res['code'] == "429":
            self.error("Request rate limit exceeded.")
            self.errorState = True
            return None

        # Catch all non-200 status codes, and presume something went wrong
        if res['code'] != '200':
            self.error(f"Unexpected HTTP response code {res['code']} from Censys API.")
            self.errorState = True
            return None

        if res['content'] is None:
            self.info('Censys returned no results')
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from Censys: {e}")
            return None

        if not isinstance(data, dict):
            self.error("Unexpected JSON response from Censys.")
            return None

        if data.get('error'):
            self.error(f"Censys returned an unexpected error: {data.get('error')}")
            return None

        return data

    @staticmethod
    def attributeName(attr):
        """Render a Censys software/OS attribute as 'vendor product version edition'."""
        if not isinstance(attr, dict):
            return None
        return ' '.join(
            filter(
                None,
                [
                    attr.get('vendor'),
                    attr.get('product'),
                    attr.get('version'),
                    attr.get('edition'),
                ]
            )
        ) or None

    @staticmethod
    def parseTime(value):
        """Parse an RFC 3339 timestamp such as 2025-03-06T19:03:55Z into a UNIX timestamp."""
        if not value or not isinstance(value, str):
            return None
        try:
            dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())

    def handleEvent(self, event):
        if self.errorState:
            return

        eventName = event.eventType

        self.debug(f"Received event, {eventName}, from {event.module}")

        if self.opts['censys_api_key'] == "":
            self.error(f"You enabled {self.__class__.__name__} but did not set a Censys Personal Access Token!")
            self.errorState = True
            return

        eventData = event.data

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName in ['NETBLOCK_OWNER', 'NETBLOCKV6_OWNER']:
            if not self.opts['netblocklookup']:
                return

            if eventName == 'NETBLOCKV6_OWNER':
                max_netblock = self.opts['maxv6netblock']
            else:
                max_netblock = self.opts['maxnetblock']

            if IPNetwork(eventData).prefixlen < max_netblock:
                self.debug(f"Network size bigger than permitted: {IPNetwork(eventData).prefixlen} > {max_netblock}")
                return

        qrylist = list()
        if eventName.startswith("NETBLOCK"):
            for ipaddr in IPNetwork(eventData):
                qrylist.append(str(ipaddr))
                self.results[str(ipaddr)] = True
        else:
            qrylist.append(eventData)

        age_limit_ts = int(time.time()) - (86400 * self.opts['age_limit_days'])

        for addr in qrylist:
            if self.checkForStop():
                return

            if self.errorState:
                return

            rec = self.queryHosts(addr)

            if not rec:
                continue

            self.debug(f"Found results for {addr} in Censys")

            # For netblocks, we need to create the associated IP address event first.
            if eventName == 'NETBLOCK_OWNER':
                pevent = SpiderFootEvent("IP_ADDRESS", addr, self.__name__, event)
                self.notifyListeners(pevent)
            elif eventName == 'NETBLOCKV6_OWNER':
                pevent = SpiderFootEvent("IPV6_ADDRESS", addr, self.__name__, event)
                self.notifyListeners(pevent)
            else:
                pevent = event

            e = SpiderFootEvent("RAW_RIR_DATA", json.dumps(rec), self.__name__, pevent)
            self.notifyListeners(e)

            location = rec.get('location')
            if isinstance(location, dict):
                geoinfo = ', '.join(
                    [
                        _f for _f in [
                            location.get('city'),
                            location.get('province'),
                            location.get('postal_code'),
                            location.get('country'),
                            location.get('continent'),
                        ] if _f
                    ]
                )
                if geoinfo:
                    e = SpiderFootEvent("GEOINFO", geoinfo, self.__name__, pevent)
                    self.notifyListeners(e)

            autonomous_system = rec.get('autonomous_system')
            if isinstance(autonomous_system, dict):
                asn = autonomous_system.get('asn')
                if asn:
                    e = SpiderFootEvent("BGP_AS_MEMBER", str(asn), self.__name__, pevent)
                    self.notifyListeners(e)

                bgp_prefix = autonomous_system.get('bgp_prefix')
                if bgp_prefix and self.sf.validIpNetwork(bgp_prefix):
                    if ':' in bgp_prefix:
                        e = SpiderFootEvent("NETBLOCKV6_MEMBER", str(bgp_prefix), self.__name__, pevent)
                    else:
                        e = SpiderFootEvent("NETBLOCK_MEMBER", str(bgp_prefix), self.__name__, pevent)
                    self.notifyListeners(e)

            operating_systems = [self.attributeName(rec.get('operating_system'))]

            softwares = list()
            tcp_banners = list()
            ports = list()
            headers_seen = list()

            for service in rec.get('services') or []:
                if not isinstance(service, dict):
                    continue

                if self.opts['age_limit_days'] > 0:
                    scan_ts = self.parseTime(service.get('scan_time'))
                    if scan_ts is not None and scan_ts < age_limit_ts:
                        self.debug(f"Service {addr}:{service.get('port')} was last scanned at {service.get('scan_time')}, skipping.")
                        continue

                port = service.get('port')
                transport_protocol = str(service.get('transport_protocol') or '').lower()
                if port:
                    # QUIC runs over UDP; ICMP has no ports.
                    if transport_protocol in ["udp", "quic"]:
                        evt_type = "UDP_PORT_OPEN"
                    elif transport_protocol == "tcp":
                        evt_type = "TCP_PORT_OPEN"
                    else:
                        evt_type = None

                    if evt_type and (evt_type, port) not in ports:
                        ports.append((evt_type, port))
                        evt = SpiderFootEvent(evt_type, f"{addr}:{port}", self.__name__, pevent)
                        self.notifyListeners(evt)

                    banner = service.get('banner')
                    if banner and evt_type == "TCP_PORT_OPEN":
                        tcp_banners.append(banner)

                for sw in service.get('software') or []:
                    s = self.attributeName(sw)
                    if s:
                        softwares.append(s)

                for os_attr in service.get('operating_systems') or []:
                    operating_systems.append(self.attributeName(os_attr))

                for endpoint in service.get('endpoints') or []:
                    if not isinstance(endpoint, dict):
                        continue

                    http = endpoint.get('http')
                    if not isinstance(http, dict):
                        continue

                    headers = http.get('headers')
                    if not isinstance(headers, dict) or not headers:
                        continue

                    # Censys returns {"Server": {"headers": ["nginx"]}}; flatten to {"Server": "nginx"}.
                    flat = dict()
                    for name, values in headers.items():
                        if isinstance(values, dict):
                            values = values.get('headers')
                        if isinstance(values, list):
                            flat[name] = ', '.join(str(v) for v in values)
                        elif values is not None:
                            flat[name] = str(values)

                    if not flat or flat in headers_seen:
                        continue

                    headers_seen.append(flat)
                    e = SpiderFootEvent(
                        "WEBSERVER_HTTPHEADERS",
                        json.dumps(flat, ensure_ascii=False),
                        self.__name__,
                        pevent
                    )
                    e.actualSource = addr
                    self.notifyListeners(e)

            for software in sorted(set(softwares)):
                evt = SpiderFootEvent("SOFTWARE_USED", software, self.__name__, pevent)
                self.notifyListeners(evt)

            for banner in sorted(set(tcp_banners)):
                evt = SpiderFootEvent("TCP_PORT_OPEN_BANNER", str(banner), self.__name__, pevent)
                self.notifyListeners(evt)

            for os_name in sorted(set(filter(None, operating_systems))):
                e = SpiderFootEvent("OPERATING_SYSTEM", os_name, self.__name__, pevent)
                self.notifyListeners(e)

# End of sfp_censys class
