# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_arin
# Purpose:      Queries the ARIN internet registry to get netblocks and other
#               bits of info.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     23/02/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_arin(SpiderFootPlugin):

    meta = {
        'name': "ARIN",
        'summary': "Queries ARIN registry for contact information.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Public Registries"],
        'dataSource': {
            'website': "https://www.arin.net/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://www.arin.net/resources/registry/whois/rws/api/",
                "https://www.arin.net/resources/registry/whois/tou/",
                "https://www.arin.net/resources/",
                "https://www.arin.net/reference/"
            ],
            'favIcon': "https://www.arin.net/img/favicon.ico",
            'logo': "https://www.arin.net/img/logo-stnd.svg",
            'description': "ARIN is a nonprofit, member-based organization that administers IP addresses & "
            "ASNs in support of the operation and growth of the Internet.\n"
            "Established in December 1997 as a Regional Internet Registry, "
            "the American Registry for Internet Numbers (ARIN) is responsible for the management "
            "and distribution of Internet number resources such as Internet Protocol (IP) addresses "
            "and Autonomous System Numbers (ASNs). ARIN manages these resources within its service region, "
            "which is comprised of Canada, the United States, and many Caribbean and North Atlantic islands.",
        }
    }

    # Default options
    opts = {}
    optdescs = {}

    results = None
    currentEventSrc = None
    keywords = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.currentEventSrc = None

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['DOMAIN_NAME', 'HUMAN_NAME']

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["RAW_RIR_DATA", "HUMAN_NAME"]

    # Fetch content and notify of the raw data
    def fetchRir(self, url):
        head = {"Accept": "application/json"}
        res = self.sf.fetchUrl(url, timeout=self.opts['_fetchtimeout'],
                               useragent=self.opts['_useragent'], headers=head)

        # Whois-RWS answers an empty search with an HTML 404 page.
        if res['code'] != "200" or not res['content']:
            return None

        return res

    # Search for points of contact by e-mail domain or name, or fetch one
    # point of contact record by its URL.
    def query(self, qtype, value):
        url = "https://whois.arin.net/rest/"

        if qtype == "domain":
            url += "pocs;domain=@" + urllib.parse.quote(value)

        if qtype == "name":
            try:
                fname, lname = value.split(" ", 1)
            except ValueError as e:
                self.debug(f"Couldn't process name: {value} ({e})")
                return None

            # "Smith, John" style names are surname first
            if fname.endswith(","):
                fname, lname = lname, fname.rstrip(",")

            url += "pocs;first=" + urllib.parse.quote(fname) + ";last=" + urllib.parse.quote(lname)

        if qtype == "contact":
            url = value

        res = self.fetchRir(url)
        if not res:
            self.debug("No info found/available for " + value + " at ARIN.")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict):
            return None

        evt = SpiderFootEvent("RAW_RIR_DATA", json.dumps(data), self.__name__, self.currentEventSrc)
        self.notifyListeners(evt)
        return data

    @staticmethod
    def pocRefs(data):
        """Point of contact references from a Whois-RWS POC search.

        Args:
            data (dict): parsed search response

        Returns:
            list: pocRef dicts ({'@handle', '@name', '$'})
        """
        refs = (data.get('pocs') or {}).get('pocRef')
        if not refs:
            return []
        # A single match is returned as a dict rather than a list
        if isinstance(refs, dict):
            refs = [refs]
        return [r for r in refs if isinstance(r, dict) and r.get('$')]

    def queryContact(self, url):
        # The same POC is often listed by several searches
        if url not in self.results:
            self.results[url] = self.query("contact", url)
        return self.results[url]

    @staticmethod
    def humanName(ref, contact):
        """Name of the person behind a POC, or None for role/organisation POCs.

        Args:
            ref (dict): pocRef from a search
            contact (dict): the POC record, if it could be fetched

        Returns:
            str: "Given Surname"
        """
        poc = (contact or {}).get('poc')
        if isinstance(poc, dict):
            if (poc.get('isRoleAccount') or {}).get('$') == "Y":
                return None
            first = (poc.get('firstName') or {}).get('$')
            last = (poc.get('lastName') or {}).get('$')
            if first and last:
                return f"{first} {last}"

        # Without the record, fall back to the reference: person POCs are
        # named "Surname, Given", role POCs ("Abuse", "Google LLC") have no
        # comma.
        name = ref.get('@name') or ''
        if ", " not in name:
            return None
        surname, given = name.split(", ", 1)
        # "Example, Inc." is an organisation
        if re.match(r'^(inc|llc|ltd|limited|corp|corporation|co|gmbh|plc|s\.?a|l\.?p)\.?$', given, re.IGNORECASE):
            return None
        return f"{given} {surname}"

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        self.currentEventSrc = event

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Names we reported came with their contact record already; searching
        # ARIN for them again would only add namesakes.
        if eventName == "HUMAN_NAME" and srcModuleName == self.__name__:
            self.debug(f"Ignoring {eventName}, from self.")
            return

        # Don't look up stuff twice
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName == "DOMAIN_NAME":
            ret = self.query("domain", eventData)
            if not ret:
                return

            # One person often holds several POC handles (one per network or
            # organisation), each listed separately; report the name once.
            reported = set()
            for p in self.pocRefs(ret):
                # The raw record carries potential e-mail addresses, and
                # tells person POCs from role accounts.
                name = self.humanName(p, self.queryContact(p['$']))
                if name and name not in reported:
                    reported.add(name)
                    evt = SpiderFootEvent("HUMAN_NAME", name, self.__name__, self.currentEventSrc)
                    self.notifyListeners(evt)

        if eventName == "HUMAN_NAME":
            ret = self.query("name", eventData)
            if not ret:
                return

            for p in self.pocRefs(ret):
                # We just want the raw data so we can get potential
                # e-mail addresses.
                self.queryContact(p['$'])

# End of sfp_arin class
