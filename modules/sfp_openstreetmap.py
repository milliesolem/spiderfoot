# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_openstreetmap
# Purpose:      SpiderFoot plug-in to retrieve latitude/longitude coordinates
#               for physical addresses from OpenStreetMap API.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2018-10-27
# Copyright:   (c) bcoles 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_openstreetmap(SpiderFootPlugin):

    meta = {
        'name': "OpenStreetMap",
        'summary': "Retrieves latitude/longitude coordinates for physical addresses from OpenStreetMap API.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Real World"],
        'dataSource': {
            'website': "https://www.openstreetmap.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://nominatim.org/release-docs/latest/api/Search/",
                "https://operations.osmfoundation.org/policies/nominatim/"
            ],
            'favIcon': "https://www.openstreetmap.org/assets/osm_logo-b7061f13a03615f787a7e0e56a0db5252eb2a217ab063183e78526a8cc10989b.svg",
            'logo': "https://www.openstreetmap.org/assets/osm_logo-b7061f13a03615f787a7e0e56a0db5252eb2a217ab063183e78526a8cc10989b.svg",
            'description': "OpenStreetMap powers map data on thousands of web sites, mobile apps, and hardware devices.",
        }
    }

    opts = {
    }

    optdescs = {
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['PHYSICAL_ADDRESS']

    # What events this module produces
    def producedEvents(self):
        return ['PHYSICAL_COORDINATES']

    # Search for address
    # https://nominatim.org/release-docs/latest/api/Search/
    # https://operations.osmfoundation.org/policies/nominatim/
    def query(self, qry):
        params = {
            'q': qry,
            'format': 'json',
            'polygon': '0',
            'addressdetails': '0'
        }

        # The usage policy requires a User-Agent identifying the application;
        # stock browser and library User-Agents are refused with HTTP 403.
        res = self.sf.fetchUrl("https://nominatim.openstreetmap.org/search?" + urllib.parse.urlencode(params),
                               timeout=self.opts['_fetchtimeout'], useragent='SpiderFoot')

        if not res or res['content'] is None:
            self.info("No location info found for " + qry)
            return None

        if res['code'] in ['403', '429']:
            self.error(f"Access to Nominatim was refused (HTTP {res['code']}); see https://operations.osmfoundation.org/policies/nominatim/")
            self.errorState = True
            return None

        if res['code'] != '200':
            self.debug(f"Unexpected HTTP response code {res['code']} from Nominatim")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, list):
            self.debug("Unexpected response from Nominatim")
            return None

        return data

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        address = eventData

        # Skip post office boxes
        if address.lower().startswith('po box'):
            self.debug("Skipping PO BOX address")
            return

        # Remove address prefixes for delivery instructions ("c/o Jane Doe, ...")
        rx1 = re.compile(r'^(c/o|care of|attn:|attention:)\s+[^,]+,\s*', flags=re.IGNORECASE)
        address = re.sub(rx1, r'', address)

        # Remove address prefixes known to return no results (floor, level, suite, etc).
        rx2 = re.compile(r'^(Level|Floor|Suite|Room)\s+[0-9a-z]+,\s*', flags=re.IGNORECASE)
        address = re.sub(rx2, r'', address)

        if not address.strip():
            return

        # Search for the cleaned address
        data = self.query(address)

        # Usage Policy mandates no more than 1 request per second
        time.sleep(1)

        if data is None:
            self.debug("Found no results for " + eventData)
            return

        self.info("Found " + str(len(data)) + " matches for " + eventData)

        for location in data:
            if not isinstance(location, dict):
                continue

            lat = location.get('lat')
            lon = location.get('lon')

            if not lat or not lon:
                continue

            coords = str(lat) + "," + str(lon)
            self.debug("Found coordinates: " + coords)

            evt = SpiderFootEvent("PHYSICAL_COORDINATES", coords, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_openstreetmap class
