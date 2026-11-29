# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_opennic
# Purpose:     SpiderFoot plug-in for resolving host names on the OpenNIC
#              alternative DNS system.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2021-10-16
# Copyright:   (c) bcoles 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

import dns.resolver

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_opennic(SpiderFootPlugin):

    meta = {
        'name': "OpenNIC DNS",
        'summary': "Resolves host names in the OpenNIC alternative DNS system.",
        'flags': [],
        'useCases': ["Investigate", "Footprint", "Passive"],
        'categories': ["DNS"],
        'dataSource': {
            'website': "https://www.opennic.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://wiki.opennic.org/",
                "https://wiki.opennic.org/opennic/dot",
                "https://wiki.opennic.org/api/geoip",
                "https://servers.opennic.org",
            ],
            'description': "An organization of hobbyists who run an alternative DNS network, "
            "also provides access to domains not administered by ICANN."
        }
    }

    opts = {
        'checkaffiliates': True,
    }

    optdescs = {
        'checkaffiliates': "Apply checks to affiliates?",
    }

    results = None

    nameservers = None

    # Long-running OpenNIC Tier 2 servers, used when the server list API
    # cannot be reached (https://servers.opennic.org/).
    fallbackNameservers = [
        "134.195.4.2",
        "94.247.43.254",
        "80.152.203.134",
        "80.153.146.105",
        "217.91.179.72",
        "195.10.195.195",
    ]

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.nameservers = None

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "INTERNET_NAME",
            "INTERNET_NAME_UNRESOLVED",
            "AFFILIATE_INTERNET_NAME",
            "AFFILIATE_INTERNET_NAME_UNRESOLVED",
        ]

    def producedEvents(self):
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "AFFILIATE_IPADDR",
            "AFFILIATE_IPV6_ADDRESS",
        ]

    def parseNameservers(self, data):
        """Parse the bare server list returned by the OpenNIC GeoIP API.

        Args:
            data (str): one IP address per line

        Returns:
            list: IPv4 addresses of OpenNIC Tier 2 servers
        """
        if not data:
            return []

        return [line.strip() for line in str(data).splitlines() if self.sf.validIP(line.strip())]

    def queryNameservers(self):
        """Current reliable OpenNIC Tier 2 servers near this host.

        OpenNIC servers are run by volunteers and come and go, so the list is
        fetched from the OpenNIC GeoIP API (https://wiki.opennic.org/api/geoip)
        and cached for a day.

        Returns:
            list: IPv4 addresses of OpenNIC Tier 2 servers
        """
        if self.nameservers:
            return self.nameservers

        servers = self.parseNameservers(self.sf.cacheGet('opennic_nameservers', 24))

        if not servers:
            res = self.sf.fetchUrl(
                "https://api.opennicproject.org/geoip/?bare&ipv=4&res=5&pct=95",
                timeout=self.opts.get('_fetchtimeout', 15),
                useragent=self.opts.get('_useragent', "SpiderFoot")
            )

            if res['code'] == "200":
                servers = self.parseNameservers(res['content'])
            else:
                self.debug(f"Unable to retrieve OpenNIC server list, code {res['code']}")

            if servers:
                self.sf.cachePut('opennic_nameservers', "\n".join(servers))

        if not servers:
            self.debug("Using built-in list of OpenNIC servers")
            servers = list(self.fallbackNameservers)

        self.nameservers = servers
        return servers

    def queryOpenNIC(self, qaddr):
        """Resolve a host name on OpenNIC.

        Args:
            qaddr (str): host name

        Returns:
            list: IPv4 and IPv6 addresses
        """
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = self.queryNameservers()

        addrs = list()

        for rdtype in ['A', 'AAAA']:
            try:
                addrs.extend(self.sf.normalizeDNS(res.resolve(qaddr, rdtype)))
            except dns.resolver.NXDOMAIN:
                self.debug(f"{qaddr} does not exist on OpenNIC")
                break
            except Exception as e:
                self.debug(f"Unable to resolve {qaddr} ({rdtype}) using OpenNIC: {e}")

        return addrs

    def tlds(self):
        """Valid OpenNIC top-level domains.

        See https://wiki.opennic.org/opennic/dot. The deprecated .free TLD is
        left out, as .free is now an ICANN TLD.

        Returns:
            list: OpenNIC TLDs (and peer TLDs).
        """
        return [
            'bbs',
            'chan',
            'cyb',
            'dyn',
            'epic',
            'geek',
            'glue',
            'gopher',
            'indy',
            'libre',
            'neo',
            'null',
            'o',
            'oss',
            'oz',
            'parody',
            'pirate',

            # Peers
            'fur',
        ]

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventData in self.results:
            return

        self.results[eventData] = True

        if eventData.lower().rstrip('.').split('.')[-1] not in self.tlds():
            return

        affiliate = False

        if "AFFILIATE" in eventName:
            if not self.opts.get('checkaffiliates', False):
                return
            affiliate = True

        addrs = self.queryOpenNIC(eventData)

        if not addrs:
            return

        self.debug(f"OpenNIC resolved {eventData} to addresses: {addrs}")

        for addr in dict.fromkeys(addrs):
            if self.sf.validIP(addr):
                if affiliate and not self.getTarget().matches(addr, includeParents=True):
                    evt = SpiderFootEvent("AFFILIATE_IPADDR", addr, self.__name__, event)
                else:
                    evt = SpiderFootEvent("IP_ADDRESS", addr, self.__name__, event)

                self.notifyListeners(evt)
            elif self.sf.validIP6(addr):
                if affiliate and not self.getTarget().matches(addr, includeParents=True):
                    evt = SpiderFootEvent("AFFILIATE_IPV6_ADDRESS", addr, self.__name__, event)
                else:
                    evt = SpiderFootEvent("IPV6_ADDRESS", addr, self.__name__, event)

                self.notifyListeners(evt)
            else:
                continue

# End of sfp_opennic class
