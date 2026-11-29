# -*- coding: utf-8 -*-
# -----------------------------------------------------------------------------
# Name:         sfp_dnscommonsrv
# Purpose:      SpiderFoot plug-in for attempting to resolve through
#               brute-forcing common DNS SRV records.
#
# Author:      Michael Scherer <misc@zarb.org>
#
# Created:     22/08/2017
# Copyright:   (c) Michael Scherer 2017
# Licence:     MIT
# -----------------------------------------------------------------------------

import dns.resolver

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_dnscommonsrv(SpiderFootPlugin):

    meta = {
        'name': "DNS Common SRV",
        'summary': "Attempts to identify hostnames through brute-forcing common DNS SRV records.",
        'flags': ["slow"],
        'useCases': ["Footprint", "Investigate"],
        'categories': ["DNS"]
    }

    opts = {}

    optdescs = {}

    events = None

    commonsrv = [
        # LDAP/Kerberos, used for Active Directory
        # https://technet.microsoft.com/en-us/library/cc961719.aspx
        '_ldap._tcp',
        '_gc._msdcs',
        '_ldap._tcp.pdc._msdcs',
        '_ldap._tcp.gc._msdcs',
        '_kerberos._tcp.dc._msdcs',
        '_kerberos._tcp',
        '_kerberos._udp',
        '_kerberos-master._tcp',
        '_kerberos-master._udp',
        '_kpasswd._tcp',
        '_kpasswd._udp',
        '_ntp._udp',

        # SIP
        '_sip._tcp',
        '_sip._udp',
        '_sip._tls',
        '_sips._tcp',

        # STUN
        # https://tools.ietf.org/html/rfc5389
        '_stun._tcp',
        '_stun._udp',
        '_stuns._tcp',

        # TURN
        # https://tools.ietf.org/html/rfc5928
        '_turn._tcp',
        '_turn._udp',
        '_turns._tcp',

        # Microsoft Teams / Skype for Business federation
        '_sipfederationtls._tcp',
        '_sipinternaltls._tcp',

        # XMPP
        # http://xmpp.org/rfcs/rfc6120.html
        # https://tools.ietf.org/html/rfc7590 (direct TLS)
        '_jabber._tcp',
        '_xmpp-client._tcp',
        '_xmpp-server._tcp',
        '_xmpps-client._tcp',
        '_xmpps-server._tcp',

        # Mail submission and access
        # https://tools.ietf.org/html/rfc6186
        # https://tools.ietf.org/html/rfc8314
        '_submission._tcp',
        '_submissions._tcp',
        '_imap._tcp',
        '_imaps._tcp',
        '_pop3._tcp',
        '_pop3s._tcp',
        # Exchange / Outlook autodiscover
        '_autodiscover._tcp',
        # JMAP
        # https://tools.ietf.org/html/rfc8620
        '_jmap._tcp',

        # CalDAV / CardDAV
        # https://tools.ietf.org/html/rfc6764
        '_caldav._tcp',
        '_caldavs._tcp',
        '_carddav._tcp',
        '_carddavs._tcp',

        # LDAP over TLS, Microsoft KMS activation
        '_ldaps._tcp',
        '_vlmcs._tcp',

        # Matrix federation
        # https://spec.matrix.org/latest/server-server-api/#resolving-server-names
        '_matrix-fed._tcp',
        '_matrix._tcp',

        # Cisco Jabber / Webex collaboration edge
        '_cisco-uds._tcp',
        '_collab-edge._tls',

        # Game and voice servers
        '_minecraft._tcp',
        '_ts3._udp',
        '_tsdns._tcp',

        # MongoDB seed lists (mongodb+srv://)
        '_mongodb._tcp'
    ]

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.events = self.tempStorage()
        self.__dataSource__ = "DNS"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['INTERNET_NAME', 'DOMAIN_NAME']

    def producedEvents(self):
        return ["DNS_SRV", "INTERNET_NAME", "AFFILIATE_INTERNET_NAME"]

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if srcModuleName == "sfp_dnscommonsrv":
            self.debug(f"Ignoring {eventName}, from self.")
            return

        eventDataHash = self.sf.hashstring(eventData)
        parentEvent = event

        if eventDataHash in self.events:
            return

        self.events[eventDataHash] = True

        res = dns.resolver.Resolver()
        if self.opts.get('_dnsserver', "") != "":
            res.nameservers = [self.opts['_dnsserver']]

        self.debug("Iterating through possible SRV records.")

        # Hosts already reported for this name. Several services often
        # point at one host (_caldav and _caldavs, _xmpp-client and
        # _xmpp-server), and the name itself is not a new host.
        reported = {eventData.lower().rstrip(".")}

        # Try resolving common names
        for srv in self.commonsrv:
            if self.checkForStop():
                return

            name = srv + "." + eventData

            # Skip hosts we've processed already
            if self.sf.hashstring(name) in self.events:
                continue
            self.events[self.sf.hashstring(name)] = True

            try:
                # dnspython 2.x takes the overall time budget as lifetime=;
                # the old query(..., timeout=) call raised TypeError on
                # every lookup, so nothing was ever found.
                answers = res.resolve(name, 'SRV', lifetime=10)
            except Exception as e:
                self.debug(f"No SRV record for {name} ({type(e).__name__})")
                continue

            # A target of "." means the service is decidedly not
            # available at this domain (RFC 2782), so it is not a host.
            targets = list()
            for a in answers:
                tgt_clean = a.target.to_text().rstrip(".").lower()
                if tgt_clean and tgt_clean not in targets:
                    targets.append(tgt_clean)

            if not targets:
                continue

            evt = SpiderFootEvent(
                "DNS_SRV",
                name,
                self.__name__,
                parentEvent
            )
            self.notifyListeners(evt)

            for tgt_clean in targets:
                if tgt_clean in reported:
                    continue
                reported.add(tgt_clean)

                if self.getTarget().matches(tgt_clean):
                    evt_type = "INTERNET_NAME"
                else:
                    evt_type = "AFFILIATE_INTERNET_NAME"

                evt = SpiderFootEvent(
                    evt_type,
                    tgt_clean,
                    self.__name__,
                    parentEvent
                )
                self.notifyListeners(evt)

# End of sfp_dnscommonsrv class
