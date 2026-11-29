# -------------------------------------------------------------------------------
# Name:         sfp_wigle
# Purpose:      Query wigle.net to identify nearby WiFi access points.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     10/09/2017
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import base64
import binascii
import datetime
import json
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_wigle(SpiderFootPlugin):

    meta = {
        'name': "WiGLE",
        'summary': "Query WiGLE to identify nearby WiFi access points.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Secondary Networks"],
        'dataSource': {
            'website': "https://wigle.net/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://api.wigle.net/",
                "https://api.wigle.net/swagger"
            ],
            'apiKeyInstructions': [
                "Visit https://wigle.net/",
                "Register a free account",
                "Navigate to https://wigle.net/account",
                "Click on 'Show my token'",
                "The encoded API key is adjacent to 'Encoded for use'"
            ],
            'favIcon': "https://wigle.net/favicon.ico?v=A0Ra9gElOR",
            'logo': "https://wigle.net/images/planet-bubble.png",
            'description': "We consolidate location and information of wireless networks world-wide to a central database, "
            "and have user-friendly desktop and web applications that can map, "
            "query and update the database via the web.\n"
            "The number of daily API queries allowed per user is throttled based on history and participation.",
        }
    }

    # Default options
    opts = {
        "api_key_encoded": "",
        "days_limit": "365",
        "variance": "0.01"
    }

    # Option descriptions
    optdescs = {
        "api_key_encoded": "Wigle.net base64-encoded API name/token pair.",
        "days_limit": "Maximum age of data to be considered valid.",
        "variance": "How tightly to bound queries against the latitude/longitude box extracted from idenified addresses. This value must be between 0.001 and 0.2."

    }

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["PHYSICAL_COORDINATES"]

    # What events this module produces
    def producedEvents(self):
        return ["WIFI_ACCESS_POINT"]

    def parseCoordinates(self, coords: str):
        """Parse a PHYSICAL_COORDINATES value ("lat,long") into floats.

        Args:
            coords (str): coordinates

        Returns:
            tuple: (latitude, longitude), or None if they are not valid
        """
        try:
            lat, lon = (float(c) for c in coords.replace(" ", "").split(","))
        except (ValueError, AttributeError):
            return None

        if not -90 <= lat <= 90 or not -180 <= lon <= 180:
            return None

        return lat, lon

    def getnetworks(self, coords):
        try:
            variance = float(self.opts['variance'])
        except (TypeError, ValueError):
            variance = 0.01
        # WiGLE only accepts a variance between 0.001 and 0.2
        variance = min(max(variance, 0.001), 0.2)

        lat, lon = coords

        # Search the box around the coordinates, nearest networks first.
        # 'onlymine' is left out on purpose: WiGLE treats any value, even
        # "false", as a request for the caller's own networks only.
        params = {
            'latrange1': f"{max(lat - variance, -90):.6f}",
            'latrange2': f"{min(lat + variance, 90):.6f}",
            'longrange1': f"{max(lon - variance, -180):.6f}",
            'longrange2': f"{min(lon + variance, 180):.6f}",
            'closestLat': str(lat),
            'closestLong': str(lon)
        }

        try:
            days_limit = int(self.opts['days_limit'])
        except (TypeError, ValueError):
            self.error(f"Invalid days_limit '{self.opts['days_limit']}', expected a number of days; not limiting by age.")
            days_limit = 0

        if days_limit > 0:
            dt = datetime.datetime.now() - datetime.timedelta(days=days_limit)
            date_calc = dt.strftime("%Y%m%d")
            params['lastupdt'] = date_calc

        hdrs = {
            "Accept": "application/json",
            "Authorization": "Basic " + self.opts['api_key_encoded']
        }

        res = self.sf.fetchUrl(
            "https://api.wigle.net/api/v2/network/search?" + urllib.parse.urlencode(params),
            timeout=30,
            useragent="SpiderFoot",
            headers=hdrs
        )

        if res['code'] == "401":
            self.error("WiGLE rejected the API key (HTTP 401).")
            self.errorState = True
            return None

        # Only look for the limit message outside a successful search: a 200
        # body also carries SSIDs, which anyone can set to "too many queries".
        if res['code'] == "429" or (res['code'] != "200" and "too many queries" in (res['content'] or '')):
            self.error("Wigle.net query limit reached for the day.")
            self.errorState = True
            return None

        if res['code'] == "404" or not res['content']:
            return None

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from WiGLE.")
            return None

        ret = list()
        try:
            info = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from WiGLE: {e}")
            return None

        if not isinstance(info, dict):
            return None

        if info.get('success') is False:
            message = str(info.get('message') or 'unknown error')
            self.error(f"WiGLE search failed: {message}")
            if "too many queries" in message.lower():
                self.errorState = True
            return None

        for r in info.get('results') or []:
            if not isinstance(r, dict):
                continue
            ssid = r.get('ssid')
            netid = r.get('netid')
            if ssid is None or netid is None:
                continue
            ret.append(f"{ssid} (Net ID: {netid})")

        return ret

    def validApiKey(self, api_key):
        if not api_key:
            return False

        try:
            if base64.b64encode(base64.b64decode(api_key)).decode('utf-8') != api_key:
                return False
        except (binascii.Error, ValueError):
            return False

        return True

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        if not self.validApiKey(self.opts['api_key_encoded']):
            self.error(f"Invalid API key for {self.__class__.__name__} module")
            self.errorState = True
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        coords = self.parseCoordinates(eventData)
        if not coords:
            self.debug(f"Could not parse coordinates: {eventData}")
            return

        nets = self.getnetworks(coords)
        if not nets:
            self.info(f"No WiFi networks found near {eventData} on Wigle.net.")
            return

        for n in nets:
            e = SpiderFootEvent("WIFI_ACCESS_POINT", n, self.__name__, event)
            self.notifyListeners(e)

# End of sfp_wigle class
