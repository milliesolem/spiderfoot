# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_hosting
# Purpose:      SpiderFoot plug-in for looking up whether IPs/Netblocks/Domains
#               appear in an IP categorization table of hosting providers.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     16/08/2015
# Copyright:   (c) Steve Micallef 2015
# Licence:     MIT
# -------------------------------------------------------------------------------

import bisect
import csv
import io

from netaddr import IPAddress

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_hosting(SpiderFootPlugin):

    meta = {
        'name': "Hosting Provider Identifier",
        'summary': "Find out if any IP addresses identified fall within known 3rd party hosting ranges, e.g. Amazon, Azure, etc.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Content Analysis"],
        'dataSource': {
            'website': "https://github.com/growlfm/ipcat",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://github.com/growlfm/ipcat",
                "https://github.com/growlfm/ipcat/blob/main/datacenters.csv",
                "https://github.com/client9/ipcat"
            ],
            'favIcon': "https://github.githubassets.com/favicons/favicon.png",
            'logo': "https://github.githubassets.com/favicons/favicon.png",
            'description': "ipcat is a list of IPv4 ranges used by datacenters, co-location centres "
            "and shared or virtual web hosting providers, i.e. addresses that end users should not be "
            "browsing from. The original client9/ipcat dataset was archived in 2023; the growlfm fork "
            "keeps the same CSV format and regenerates the cloud provider ranges several times a week.",
        }
    }

    # Default options
    opts = {
    }

    # Option descriptions
    optdescs = {
    }

    # Same file format as the archived client9/ipcat list:
    # ip-start,ip-end (inclusive, dotted quad),provider name,provider URL
    DATA_URL = "https://raw.githubusercontent.com/growlfm/ipcat/main/datacenters.csv"
    CACHE_KEY = "sfipcat_growlfm"

    # Target
    results = None
    ranges = None
    starts = None
    maxends = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.ranges = None
        self.starts = None
        self.maxends = None
        self.errorState = False
        self.__dataSource__ = "ipcat"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['IP_ADDRESS']

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["PROVIDER_HOSTING"]

    def parseRanges(self, content: str) -> list:
        """Parse the ipcat CSV into a sorted list of (start, end, name, url) tuples.

        Args:
            content (str): datacenters.csv content

        Returns:
            list: IPv4 ranges as integers, sorted by start address
        """
        ranges = list()

        for row in csv.reader(io.StringIO(content)):
            if len(row) != 4:
                continue

            start, end, title, url = [c.strip() for c in row]

            try:
                start_ip = IPAddress(start)
                end_ip = IPAddress(end)
            except Exception as e:
                self.debug(f"Skipping unparsable ipcat line {row}: {e}")
                continue

            if start_ip.version != 4 or end_ip.version != 4 or start_ip > end_ip:
                continue

            ranges.append((int(start_ip), int(end_ip), title, url))

        ranges.sort()
        return ranges

    def loadRanges(self):
        if self.ranges is not None:
            return self.ranges

        content = self.sf.cacheGet(self.CACHE_KEY, 48)
        ranges = self.parseRanges(content) if content else None

        if not ranges:
            res = self.sf.fetchUrl(self.DATA_URL, timeout=self.opts['_fetchtimeout'],
                                   useragent=self.opts['_useragent'])

            if res['code'] != '200' or not res['content']:
                self.error(f"Unable to fetch {self.DATA_URL} (HTTP {res['code']})")
                self.errorState = True
                return None

            ranges = self.parseRanges(res['content'])
            if not ranges:
                self.error(f"No hosting ranges could be parsed from {self.DATA_URL}")
                self.errorState = True
                return None

            self.sf.cachePut(self.CACHE_KEY, res['content'])

        self.ranges = ranges
        self.starts = [r[0] for r in ranges]
        # Highest end address among ranges[0..i], so a lookup can tell when no
        # earlier (possibly enclosing) range can still contain an address.
        self.maxends = list()
        for r in ranges:
            self.maxends.append(max(r[1], self.maxends[-1]) if self.maxends else r[1])
        return self.ranges

    def queryAddr(self, qaddr):
        ranges = self.loadRanges()
        if not ranges:
            return None

        try:
            ip = IPAddress(qaddr)
        except Exception as e:
            self.debug(f"Encountered an issue processing an IP: {e}")
            return None

        if ip.version != 4:
            return None

        # Start from the last range beginning at or before the address and walk
        # back only while an earlier range could still reach it. The list has
        # no overlaps today, so this normally checks a single range; if a
        # nested range ever appears the most specific match wins.
        addr = int(ip)
        idx = bisect.bisect_right(self.starts, addr) - 1
        while idx >= 0 and self.maxends[idx] >= addr:
            start, end, title, url = ranges[idx]
            if start <= addr <= end:
                return [title, url]
            idx -= 1

        return None

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            return

        self.results[eventData] = True

        ret = self.queryAddr(eventData)
        if ret:
            evt = SpiderFootEvent("PROVIDER_HOSTING", ret[0] + ": " + ret[1],
                                  self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_hosting class
