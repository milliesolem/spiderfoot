# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_ripe
# Purpose:      Queries Internet registryes like RIPE (incl. ARIN) to get
#               netblocks and other bits of info.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     8/12/2013
# Copyright:   (c) Steve Micallef 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_ripe(SpiderFootPlugin):

    meta = {
        'name': "RIPE",
        'summary': "Queries the RIPE registry (includes ARIN data) to identify netblocks and other info.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Public Registries"],
        'dataSource': {
            'website': "https://www.ripe.net/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://stat.ripe.net/docs/data-api/ripestat-data-api",
                "https://stat.ripe.net/docs/data-api/api-endpoints/network-info",
                "https://stat.ripe.net/docs/data-api/api-endpoints/whois",
                "https://stat.ripe.net/docs/data-api/api-endpoints/announced-prefixes",
                "https://docs.db.ripe.net/"
            ],
            'favIcon': "https://www.ripe.net/favicon.ico",
            'logo': "https://www.ripe.net/++resource++ripe.plonetheme.images/RIPE_NCC_logo.png",
            'description': "We're an independent, not-for-profit membership organisation that supports the "
                           "infrastructure of the Internet through technical coordination in our service region. "
                           "Our most prominent activity is to act as the Regional Internet Registry (RIR) providing "
                           "global Internet resources and related services (IPv4, IPv6 and AS Number resources) "
                           "to members in our service region.",
        }
    }

    # Default options
    opts = {}
    optdescs = {}

    results = None
    currentEventSrc = None
    memCache = None
    nbreported = None
    keywords = None
    lastContent = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.memCache = self.tempStorage()
        self.currentEventSrc = None
        self.nbreported = self.tempStorage()
        self.lastContent = None

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return [
            'IP_ADDRESS',
            'IPV6_ADDRESS',
            'NETBLOCK_MEMBER',
            'NETBLOCK_OWNER',
            'NETBLOCKV6_MEMBER',
            'NETBLOCKV6_OWNER',
            'BGP_AS_OWNER',
            'BGP_AS_MEMBER',
        ]

    # What events this module produces
    def producedEvents(self):
        return [
            'NETBLOCK_MEMBER',
            'NETBLOCK_OWNER',
            'NETBLOCKV6_MEMBER',
            'NETBLOCKV6_OWNER',
            'BGP_AS_MEMBER',
            'BGP_AS_OWNER',
            'RAW_RIR_DATA',
        ]

    # RIPEstat asks regular API users to identify themselves with this
    # parameter: https://stat.ripe.net/docs/data-api/ripestat-data-api
    sourceapp = "spiderfoot"

    def dataUrl(self, call: str, resource: str) -> str:
        params = urllib.parse.urlencode({'resource': resource, 'sourceapp': self.sourceapp})
        return f"https://stat.ripe.net/data/{call}/data.json?{params}"

    # Fetch content and notify of the raw data
    def fetchRir(self, url):
        if url in self.memCache:
            self.lastContent = self.memCache[url]['content']
            return self.memCache[url]

        res = self.sf.fetchUrl(url, timeout=self.opts['_fetchtimeout'],
                               useragent=self.opts['_useragent'])
        if res['content'] is not None:
            self.memCache[url] = res
            self.lastContent = res['content']

        return res

    # Fetch a RIPEstat data call and return its 'data' member
    def fetchData(self, call: str, resource: str):
        res = self.fetchRir(self.dataUrl(call, resource))
        if res['content'] is None:
            self.debug(f"No {call} data found/available for {resource} at RIPEstat.")
            return None

        try:
            j = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(j, dict):
            return None

        if j.get('status') != 'ok':
            messages = j.get('messages') or []
            self.debug(f"RIPEstat {call} call for {resource} failed: {messages}")
            return None

        data = j.get('data')
        if not isinstance(data, dict):
            return None

        return data

    # Get the routed prefix and origin ASNs for an IP
    def ipNetworkInfo(self, ipaddr):
        data = self.fetchData('network-info', ipaddr)
        if not data:
            self.debug(f"No netblock info found/available for {ipaddr} at RIPE.")
            return None

        return data

    # Get the netblock the IP resides in
    def ipNetblock(self, ipaddr):
        data = self.ipNetworkInfo(ipaddr)
        if not data:
            return None

        # Unrouted addresses come back with an empty prefix
        prefix = data.get("prefix")
        if not prefix:
            self.debug("Could not identify network prefix.")
            return None

        return prefix

    # Query WHOIS data
    def queryWhois(self, qry):
        data = self.fetchData('whois', qry)
        if not data:
            self.debug(f"No results for {qry} at RIPE.")
            return None

        return data

    # Get the AS owning the netblock
    def netblockAs(self, prefix):
        whois = self.queryWhois(prefix)

        if not whois:
            return None

        try:
            if len(whois["irr_records"]) > 0:
                data = whois["irr_records"][0]
            else:
                data = whois["records"][0]
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        asn = None
        for rec in data:
            if rec.get("key") == "origin":
                asn = rec.get("value")
                break

        if not asn:
            return None

        asn = str(asn).strip().upper()
        if asn.startswith("AS"):
            asn = asn[2:]

        if not asn.isdigit():
            return None

        return asn

    # Owner information about an AS or netblock
    def entityOwnerInfo(self, entity):
        whois = self.queryWhois(entity)

        if not whois:
            return None

        data = whois.get("records")
        if not isinstance(data, list):
            self.debug("No whois records in RIPEstat response.")
            return None

        ownerinfo = dict()
        # Which keys to look for ownership information in (prefix)
        ownerkeys = ["as", "value", "auth", "desc", "org", "mnt", "admin", "tech"]

        for rec in data:
            for d in rec:
                for k in ownerkeys:
                    key = d.get('key')
                    value = d.get('value')
                    if not key or not value:
                        continue

                    if not key.lower().startswith(k):
                        continue

                    if value.lower() in ["null", "none", "none specified"]:
                        continue

                    if key in ownerinfo:
                        ownerinfo[key].append(value)
                    else:
                        ownerinfo[key] = [value]

        self.debug(f"Found owner info: {ownerinfo}")
        return ownerinfo

    # Netblocks owned by an AS
    def asNetblocks(self, asn):
        data = self.fetchData('announced-prefixes', f"AS{asn}")
        if not data:
            self.debug(f"No netblocks info found/available for AS{asn} at RIPE.")
            return None

        netblocks = list()
        for rec in data.get("prefixes") or []:
            prefix = rec.get("prefix")
            if not prefix:
                continue
            netblocks.append(prefix)
            self.info(f"Additional netblock found from same AS: {prefix}")

        return netblocks

    # Neighbours to an AS
    def asNeighbours(self, asn):
        data = self.fetchData('asn-neighbours', f"AS{asn}")
        if not data:
            self.debug(f"No neighbour info found/available for AS{asn} at RIPE.")
            return None

        neighbours = list()
        for rec in data.get("neighbours") or []:
            if rec.get('asn') is not None:
                neighbours.append(str(rec['asn']))

        return neighbours

    # Determine whether there is a textual link between the target
    # and the string supplied.
    def findName(self, string):
        # Simplest check to perform..
        for n in self.getTarget().getNames():
            if n in string:
                return True

        if self.keywords is None:
            self.keywords = self.sf.domainKeywords(
                self.getTarget().getNames(),
                self.opts['_internettlds']
            )

        # Slightly more complex..
        rx = [
            r'^{0}[-_/\'\"\\\.,\?\!\s\d].*',
            r'.*[-_/\'\"\\\.,\?\!\s]{0}$',
            r'.*[-_/\'\"\\\.,\?\!\s]{0}[-_/\'\"\\\.,\?\!\s\d].*'
        ]

        # Mess with the keyword as a last resort..
        keywordList = set()
        for kw in self.keywords:
            # Create versions of the keyword, esp. if hyphens are involved.
            keywordList.add(kw)
            keywordList.add(kw.replace('-', ' '))
            keywordList.add(kw.replace('-', '_'))
            keywordList.add(kw.replace('-', ''))

        for kw in keywordList:
            for r in rx:
                if re.match(r.format(kw), string, re.IGNORECASE) is not None:
                    return True

        return False

    # Owns the AS or not?
    def ownsAs(self, asn):
        # Determine whether the AS is owned by our target
        ownerinfo = self.entityOwnerInfo(asn)

        if not ownerinfo:
            return False

        for k in list(ownerinfo.keys()):
            items = ownerinfo[k]
            for item in items:
                if self.findName(item.lower()):
                    return True

        return False

    # Owns the netblock or not?
    def ownsNetblock(self, netblock):
        # Determine whether the netblock is owned by our target
        ownerinfo = self.entityOwnerInfo(netblock)

        if not ownerinfo:
            return False

        for k in list(ownerinfo.keys()):
            items = ownerinfo[k]
            for item in items:
                if self.findName(item.lower()):
                    return True

        return False

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        self.currentEventSrc = event

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Don't look up stuff twice
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        # BGP AS Owner -> Other Netblocks
        if eventName == "BGP_AS_OWNER":
            # Don't report additional netblocks from this AS if we've
            # already found this AS before.
            if eventData in self.nbreported:
                return

            # Find all the netblocks owned by this AS
            self.nbreported[eventData] = True
            asn = eventData.strip().upper()
            if asn.startswith("AS"):
                asn = asn[2:]
            netblocks = self.asNetblocks(asn)
            if not netblocks:
                return

            for netblock in netblocks:
                if netblock in self.results:
                    continue

                # Technically this netblock was identified via the AS, not
                # the original IP event, so link it to asevt, not event.
                if ":" in netblock:
                    evt = SpiderFootEvent("NETBLOCKV6_OWNER", netblock, self.__name__, event)
                    self.notifyListeners(evt)
                else:
                    evt = SpiderFootEvent("NETBLOCK_OWNER", netblock, self.__name__, event)
                    self.notifyListeners(evt)

            evt = SpiderFootEvent("RAW_RIR_DATA", self.lastContent, self.__name__, event)
            self.notifyListeners(evt)

            return

        # NETBLOCK -> AS and other owned netblocks
        if eventName.startswith("NETBLOCK"):
            # Get the BGP AS the netblock is a part of
            asn = self.netblockAs(eventData)
            if asn is None:
                self.debug(f"Could not identify BGP AS for {eventData}")
                return

            if eventName in ["NETBLOCK_OWNER", "NETBLOCKV6_OWNER"] and self.ownsAs(asn):
                asevt = SpiderFootEvent("BGP_AS_OWNER", asn, self.__name__, event)
                self.notifyListeners(asevt)
                evt = SpiderFootEvent("RAW_RIR_DATA", self.lastContent, self.__name__, event)
                self.notifyListeners(evt)
            else:
                asevt = SpiderFootEvent("BGP_AS_MEMBER", asn, self.__name__, event)
                self.notifyListeners(asevt)

            return

        # IP ADDRESS -> NETBLOCK
        if eventName in ["IP_ADDRESS", "IPV6_ADDRESS"]:
            # Get the Netblock the IP is a part of
            prefix = self.ipNetblock(eventData)
            if prefix is None:
                self.debug(f"Could not identify network prefix for {eventData}")
                return

            # Get the BGP AS the netblock is a part of. Prefixes without an
            # IRR route object still carry their origin in network-info.
            asn = self.netblockAs(prefix)
            if asn is None:
                asns = (self.ipNetworkInfo(eventData) or {}).get("asns") or []
                if asns:
                    asn = str(asns[0])

            if asn is None:
                self.debug(f"Could not identify BGP AS for {prefix}")
                return

            if not self.sf.validIpNetwork(prefix):
                self.debug(f"Invalid network prefix for {eventData}: {prefix}")
                return

            self.info(f"Netblock found: {prefix} ({asn})")
            if self.ownsNetblock(prefix):
                relationship = "OWNER"
            else:
                relationship = "MEMBER"

            if ":" in prefix:
                evt = SpiderFootEvent("NETBLOCKV6_" + relationship, prefix, self.__name__, event)
            else:
                evt = SpiderFootEvent("NETBLOCK_" + relationship, prefix, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_ripe class
