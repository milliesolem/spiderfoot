# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_dnsraw
# Purpose:      SpiderFoot plug-in for collecting raw DNS records.
#               Also extracts hostnames from SPF records.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     07/07/2017
# Copyright:   (c) Steve Micallef 2017
# Licence:     MIT
# -------------------------------------------------------------------------------

import re

import dns.message
import dns.query
import dns.rdatatype
import dns.resolver

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_dnsraw(SpiderFootPlugin):

    meta = {
        'name': "DNS Raw Records",
        'summary': "Retrieves raw DNS records such as MX, TXT and others.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["DNS"]
    }

    # Default options
    opts = {
        'verify': True,
    }

    # Option descriptions
    optdescs = {
        'verify': "Verify identified hostnames resolve."
    }

    events = None
    checked = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.events = self.tempStorage()
        self.checked = self.tempStorage()
        self.__dataSource__ = "DNS"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['INTERNET_NAME', 'DOMAIN_NAME', 'DOMAIN_NAME_PARENT']

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["PROVIDER_MAIL", "PROVIDER_DNS", "RAW_DNS_RECORDS", "DNS_TEXT", "DNS_SPF",
                'INTERNET_NAME', 'INTERNET_NAME_UNRESOLVED',
                'AFFILIATE_INTERNET_NAME', 'AFFILIATE_INTERNET_NAME_UNRESOLVED']

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        eventDataHash = self.sf.hashstring(eventData)
        parentEvent = event

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventDataHash in self.events:
            self.debug("Skipping duplicate event for " + eventData)
            return

        self.events[eventDataHash] = True

        self.debug("Gathering DNS records for " + eventData)

        domains = list()

        if self.opts.get('_dnsserver', "") != "":
            nameserver = self.opts['_dnsserver']
        else:
            try:
                nameserver = dns.resolver.get_default_resolver().nameservers[0]
            except Exception as e:
                self.error(f"No DNS resolver available to look up {eventData} ({e})")
                return

        for rec in ['CNAME', 'MX', 'NS', 'TXT']:
            if self.checkForStop():
                return

            try:
                req = dns.message.make_query(eventData, dns.rdatatype.from_text(rec))
                # Large TXT/SPF answers are truncated over UDP; retry them over TCP.
                res, _ = dns.query.udp_with_fallback(req, nameserver, timeout=30)
            except Exception as e:
                self.error(f"Failed to obtain DNS response for {eventData} ({e})")
                continue

            if not len(res.answer):
                continue

            # Iterate through DNS answers
            for rrset in res.answer:
                if str(rrset) in self.checked:
                    continue

                self.checked[str(rrset)] = True

                evt = SpiderFootEvent("RAW_DNS_RECORDS", str(rrset), self.__name__, parentEvent)
                self.notifyListeners(evt)

                for rdata in rrset:
                    if rrset.rdtype == dns.rdatatype.CNAME:
                        host = self.hostname(rdata.target)
                        if host:
                            domains.append(host)

                    elif rrset.rdtype == dns.rdatatype.MX:
                        # A null MX ("0 .", RFC 7505) says the domain accepts no mail.
                        host = self.hostname(rdata.exchange)
                        if not host:
                            continue
                        evt = SpiderFootEvent("PROVIDER_MAIL", host, self.__name__, parentEvent)
                        self.notifyListeners(evt)
                        domains.append(host)

                    elif rrset.rdtype == dns.rdatatype.NS:
                        host = self.hostname(rdata.target)
                        if not host:
                            continue
                        evt = SpiderFootEvent("PROVIDER_DNS", host, self.__name__, parentEvent)
                        self.notifyListeners(evt)
                        domains.append(host)

                    elif rrset.rdtype == dns.rdatatype.TXT:
                        # A TXT record longer than 255 bytes arrives as several
                        # character-strings that make up one value (RFC 7208 3.3).
                        strdata = b''.join(rdata.strings).decode('utf-8', errors='replace')
                        if not strdata:
                            continue

                        evt = SpiderFootEvent("DNS_TEXT", strdata, self.__name__, parentEvent)
                        self.notifyListeners(evt)

                        # SPF records begin with their version tag (RFC 7208 4.5, RFC 4406).
                        if not strdata.strip().lower().startswith(("v=spf1", "spf2.0/")):
                            continue

                        evt = SpiderFootEvent("DNS_SPF", strdata, self.__name__, parentEvent)
                        self.notifyListeners(evt)

                        for domain in re.findall(r'(?:include:|redirect=)([^\s]+)', strdata, re.IGNORECASE):
                            # Skip macros and underscore-prefixed policy names.
                            if '_' in domain or '%' in domain:
                                continue
                            domains.append(domain.lower().rstrip('.'))

        for domain in dict.fromkeys(domains):
            if self.getTarget().matches(domain, includeChildren=True, includeParents=True):
                evt_type = 'INTERNET_NAME'
            else:
                evt_type = 'AFFILIATE_INTERNET_NAME'

            if self.opts['verify'] and not self.sf.resolveHost(domain) and not self.sf.resolveHost6(domain):
                self.debug(f"Host {domain} could not be resolved")
                evt_type += '_UNRESOLVED'

            evt = SpiderFootEvent(evt_type, domain, self.__name__, parentEvent)
            self.notifyListeners(evt)

    @staticmethod
    def hostname(name) -> str:
        """Presentation form of a DNS name without the trailing dot ('' for the root)."""
        return name.to_text(omit_final_dot=True).lower().rstrip('.')

# End of sfp_dnsraw class
