# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_dnszonexfer
# Purpose:      SpiderFoot plug-in for attempting a DNS zone transfer.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     22/08/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import dns.name
import dns.query
import dns.rdatatype
import dns.zone

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_dnszonexfer(SpiderFootPlugin):

    meta = {
        'name': "DNS Zone Transfer",
        'summary': "Attempts to perform a full DNS zone transfer.",
        'flags': [],
        'useCases': ["Footprint", "Investigate"],
        'categories': ["DNS"]
    }

    opts = {
        "timeout": 30
    }

    optdescs = {
        "timeout": "Timeout in seconds"
    }

    events = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.events = self.tempStorage()
        self.__dataSource__ = "DNS"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['PROVIDER_DNS']

    def producedEvents(self):
        return ["RAW_DNS_RECORDS", "INTERNET_NAME"]

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        eventDataHash = self.sf.hashstring(eventData)
        parentEvent = event

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if srcModuleName == "sfp_dnszonexfer":
            self.debug(f"Ignoring {eventName}, from self.")
            return

        if eventDataHash in self.events:
            self.debug("Skipping duplicate event for " + eventData)
            return

        self.events[eventDataHash] = True

        # Get the name server's IP. This is to avoid DNS leaks
        # when attempting to resolve the name server during
        # the zone transfer.
        if self.sf.validIP(eventData) or self.sf.validIP6(eventData):
            nsip = eventData
        else:
            nsips = [n for n in self.sf.resolveHost(eventData) if self.sf.validIP(n)]
            if not nsips:
                nsips = [n for n in self.sf.resolveHost6(eventData) if self.sf.validIP6(n)]
            if not nsips:
                self.debug(f"Couldn't resolve the name server {eventData}, so not attempting zone transfer.")
                return
            nsip = nsips[0]

        for name in self.getTarget().getNames():
            if self.checkForStop():
                return

            if self.sf.validIP(name) or self.sf.validIP6(name):
                continue

            self.debug("Trying for name: " + name)
            try:
                z = dns.zone.from_xfr(dns.query.xfr(nsip, name, timeout=int(self.opts["timeout"])))
            except Exception as e:
                self.info(f"Unable to perform DNS zone transfer for {eventData} ({name}): {e}")
                continue

            ret = [z[n].to_text(n) for n in z.nodes.keys()]
            evt = SpiderFootEvent("RAW_DNS_RECORDS", "\n".join(ret), self.__name__, parentEvent)
            self.notifyListeners(evt)

            # Report every name in the zone that has an address or alias
            # record. Names come back relative to the zone origin.
            hosts = list()
            for rname, _ttl, rdata in z.iterate_rdatas():
                if rdata.rdtype not in (dns.rdatatype.A, dns.rdatatype.AAAA, dns.rdatatype.CNAME):
                    continue
                if rname == dns.name.empty or rname.is_wild():
                    continue
                host = rname.derelativize(z.origin).to_text(omit_final_dot=True).lower()
                if host not in hosts:
                    hosts.append(host)

            for host in hosts:
                self.debug("Matched: " + host)
                evt = SpiderFootEvent("INTERNET_NAME", host, self.__name__, parentEvent)
                self.notifyListeners(evt)

# End of sfp_dnszonexfer class
