# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_torexits
# Purpose:     Checks if an IP address or netblock appears on the TOR Metrics
#              exit node list.
#
# Author:       steve@binarypool.com
#
# Created:     14/12/2013
# Copyright:   (c) Steve Micallef, 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

import json

from netaddr import IPAddress, IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_torexits(SpiderFootPlugin):

    meta = {
        'name': "TOR Exit Nodes",
        'summary': "Check if an IP adddress or netblock appears on the Tor Metrics exit node list.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Secondary Networks"],
        'dataSource': {
            'website': "https://metrics.torproject.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://metrics.torproject.org/rs.html#search/flag:exit",
                "https://metrics.torproject.org/onionoo.html",
            ],
            'favIcon': "https://metrics.torproject.org/images/favicon.ico",
            'logo': "https://metrics.torproject.org/images/tor-metrics-white@2x.png",
            'description': "The relay search tool displays data about single relays and bridges in the Tor network."
        },
    }

    opts = {
        'checkaffiliates': True,
        'cacheperiod': 1,
        'checknetblocks': True,
    }

    optdescs = {
        'checkaffiliates': "Apply checks to affiliates?",
        'cacheperiod': "Hours to cache list data before re-fetching.",
        'checknetblocks': "Report if any malicious IPs are found within owned netblocks?",
    }

    # Only the address fields are needed; the full details document is ~65 times larger.
    EXIT_URL = "https://onionoo.torproject.org/details?search=flag:exit&fields=or_addresses,exit_addresses"

    results = None
    errorState = False
    exitNodes = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.exitNodes = None
        self.__dataSource__ = "torproject.org"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "AFFILIATE_IPADDR",
            "AFFILIATE_IPV6_ADDRESS",
            "NETBLOCK_OWNER",
            "NETBLOCKV6_OWNER",
        ]

    def producedEvents(self):
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "TOR_EXIT_NODE",
        ]

    @staticmethod
    def normaliseIP(ip):
        """Write IPv6 addresses in their compressed lower-case form so lookups match."""
        if ':' not in ip:
            return ip
        try:
            return str(IPAddress(ip))
        except Exception:
            return ip.lower()

    def queryExitNodes(self, ip):
        exit_addresses = self.retrieveExitNodes()

        if not exit_addresses:
            self.errorState = True
            return False

        if self.normaliseIP(ip) in exit_addresses:
            self.debug(f"IP address {ip} found in TOR exit node list.")
            return True

        return False

    def exitNodesInNetblock(self, netblock):
        """Exit node addresses inside a netblock, without walking every address in it."""
        exit_addresses = self.retrieveExitNodes()

        if not exit_addresses:
            self.errorState = True
            return []

        try:
            net = IPNetwork(netblock)
        except Exception as e:
            self.debug(f"Invalid netblock {netblock}: {e}")
            return []

        found = list()
        for ip in exit_addresses:
            try:
                addr = IPAddress(ip)
            except Exception:
                continue
            if addr.version == net.version and addr in net:
                found.append(addr)

        return [str(addr) for addr in sorted(found)]

    def retrieveExitNodes(self):
        if self.exitNodes is not None:
            return self.exitNodes

        exit_addresses = self.sf.cacheGet('torexitnodes', self.opts.get('cacheperiod', 1))

        if exit_addresses is not None:
            self.exitNodes = self.parseExitNodes(exit_addresses)
            return self.exitNodes

        res = self.sf.fetchUrl(
            self.EXIT_URL,
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
        )

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from onionoo.torproject.org.")
            self.errorState = True
            return None

        if not res['content']:
            self.error("Received no content from onionoo.torproject.org.")
            self.errorState = True
            return None

        self.exitNodes = self.parseExitNodes(res['content'])

        if self.exitNodes:
            self.sf.cachePut("torexitnodes", res['content'])

        return self.exitNodes

    def parseExitNodes(self, data):
        """Extract exit node IP addresses from TOR relay search results

        Args:
            data (str): TOR relay search results

        Returns:
            set: TOR exit IP addresses (IPv6 in compressed form)
        """
        ips = set()

        if not data:
            return ips

        try:
            results = json.loads(data)
        except Exception as e:
            self.error(f"Error processing JSON response: {e}")
            return None

        if not isinstance(results, dict):
            self.error("Unexpected response from onionoo.torproject.org.")
            return None

        relays = results.get('relays')

        if not relays:
            return ips

        for relay in relays:
            if not isinstance(relay, dict):
                continue

            or_addresses = relay.get('or_addresses')

            if or_addresses:
                for ip in or_addresses:
                    # IPv6 addresses are wrapped in [] (For example: "[2620:7:6003::141]:81")
                    if ip.startswith("["):
                        ip = ip.split('[')[1].split(']')[0]
                        if self.sf.validIP6(ip):
                            ips.add(self.normaliseIP(ip))
                    else:
                        ip = ip.split(':')[0]
                        if self.sf.validIP(ip):
                            ips.add(ip)

            # Addresses the relay was seen exiting from, which may differ from its OR addresses.
            exit_addresses = relay.get('exit_addresses')

            if exit_addresses:
                for ip in exit_addresses:
                    if self.sf.validIP(ip):
                        ips.add(ip)
                    elif self.sf.validIP6(ip):
                        ips.add(self.normaliseIP(ip))

        return ips

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        if self.errorState:
            return

        self.results[eventData] = True

        if eventName in ['AFFILIATE_IPADDR', 'AFFILIATE_IPV6_ADDRESS']:
            if not self.opts.get('checkaffiliates', False):
                return

        if eventName in ['NETBLOCK_OWNER', 'NETBLOCKV6_OWNER']:
            if not self.opts.get('checknetblocks', False):
                return

        if eventName.startswith("NETBLOCK"):
            # Walk the exit list rather than the netblock: an IPv6 /48 has 2^80 addresses.
            addrs = self.exitNodesInNetblock(eventData)
        elif self.queryExitNodes(eventData):
            addrs = [eventData]
        else:
            addrs = []

        for addr in addrs:
            if self.checkForStop():
                return

            if eventName.startswith("NETBLOCK"):
                if addr in self.results:
                    continue
                self.results[addr] = True

            # For netblocks, we need to create the associated IP address event first.
            if eventName == 'NETBLOCK_OWNER':
                pevent = SpiderFootEvent("IP_ADDRESS", addr, self.__name__, event)
                self.notifyListeners(pevent)
            elif eventName == 'NETBLOCKV6_OWNER':
                pevent = SpiderFootEvent("IPV6_ADDRESS", addr, self.__name__, event)
                self.notifyListeners(pevent)
            else:
                pevent = event

            self.debug(f"IP address {addr} found in TOR exit node list.")
            evt = SpiderFootEvent("TOR_EXIT_NODE", addr, self.__name__, pevent)
            self.notifyListeners(evt)

# End of sfp_torexits class
