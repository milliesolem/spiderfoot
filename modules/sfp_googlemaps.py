# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_googlemaps
# Purpose:      SpiderFoot plug-in to geocode physical addresses with the
#               Google Maps Platform Geocoding API, identifying the formatted
#               address and latitude/longitude coordinates.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     18/03/2017
# Copyright:   (c) Steve Micallef 2017
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_googlemaps(SpiderFootPlugin):

    meta = {
        'name': "Google Maps",
        'summary': "Identifies potential physical addresses and latitude/longitude coordinates.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Real World"],
        'dataSource': {
            'website': "https://mapsplatform.google.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://developers.google.com/maps/documentation/geocoding/guides-v3/requests-geocoding",
                "https://developers.google.com/maps/documentation/geocoding/guides-v3/get-api-key"
            ],
            'apiKeyInstructions': [
                "Visit https://console.cloud.google.com/google/maps-apis/start",
                "Sign in with a Google account and create (or select) a project with billing enabled",
                "Enable the 'Geocoding API' for the project",
                "Navigate to https://console.cloud.google.com/apis/credentials",
                "Click on 'Create credentials' and select 'API key'",
                "The API Key will be listed under 'API Keys'"
            ],
            'favIcon': "https://www.gstatic.com/devrel-devsite/prod/v2210deb8920cd4a55bd580441aa58e7853afc04b39a9d9ac4198e1cd7fbe04ef/cloud/images/favicons/onecloud/favicon.ico",
            'logo': "https://www.gstatic.com/devrel-devsite/prod/v2210deb8920cd4a55bd580441aa58e7853afc04b39a9d9ac4198e1cd7fbe04ef/cloud/images/cloud-logo.svg",
            'description': "Explore where real-world insights and immersive location experiences can take your business.\n"
            "Build with reliable, comprehensive data for over 200 countries and territories.\n"
            "Scale confidently, backed by our infrastructure.",
        }
    }

    opts = {
        "api_key": ""
    }
    optdescs = {
        "api_key": "Google Geocoding API Key."
    }
    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['PHYSICAL_ADDRESS']

    def producedEvents(self):
        return ["PHYSICAL_ADDRESS", "PHYSICAL_COORDINATES", "RAW_RIR_DATA"]

    # https://developers.google.com/maps/documentation/geocoding/guides-v3/requests-geocoding
    def query(self, address):
        """Geocode an address.

        Args:
            address (str): free-form postal address

        Returns:
            dict: the first geocoding result and the raw response, or None
        """
        params = urllib.parse.urlencode({
            'key': self.opts['api_key'],
            'address': address
        })

        res = self.sf.fetchUrl(
            f"https://maps.googleapis.com/maps/api/geocode/json?{params}",
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent']
        )

        if not res or res['content'] is None:
            self.info(f"No location info found for {address}")
            return None

        if res['code'] != '200':
            self.error(f"Unexpected HTTP response code {res['code']} from Google Maps")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict):
            self.debug("Unexpected response from Google Maps")
            return None

        status = data.get('status')

        if status == 'ZERO_RESULTS':
            self.debug(f"No location info found for {address}")
            return None

        if status in ['REQUEST_DENIED', 'OVER_DAILY_LIMIT']:
            # Invalid or missing key, billing disabled or usage cap exceeded
            self.error(f"Google Maps rejected the request ({status}): {data.get('error_message', '')}")
            self.errorState = True
            return None

        if status == 'OVER_QUERY_LIMIT':
            self.error("Google Maps API rate limit exceeded.")
            return None

        if status != 'OK':
            self.error(f"Google Maps returned status {status}: {data.get('error_message', '')}")
            return None

        results = data.get('results')
        if not results or not isinstance(results[0], dict):
            return None

        return {'raw': res['content'], 'result': results[0]}

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        # Do not geocode the formatted addresses this module produced itself
        if srcModuleName == "sfp_googlemaps":
            self.debug(f"Ignoring {eventName}, from self.")
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "":
            self.error(
                f"You enabled {self.__class__.__name__} but did not set an API key!"
            )
            self.errorState = True
            return

        res = self.query(eventData)

        if not res:
            self.debug(f"No information found for {eventData}")
            return

        evt = SpiderFootEvent(
            "RAW_RIR_DATA",
            res['raw'],
            self.__name__,
            event
        )
        self.notifyListeners(evt)

        data = res['result']

        geometry = data.get('geometry')
        if isinstance(geometry, dict):
            location = geometry.get('location')
            if isinstance(location, dict):
                lat = location.get('lat')
                lng = location.get('lng')
                if lat is not None and lng is not None:
                    evt = SpiderFootEvent(
                        "PHYSICAL_COORDINATES",
                        f"{lat},{lng}",
                        self.__name__,
                        event
                    )
                    self.notifyListeners(evt)

        formatted_address = data.get('formatted_address')
        if formatted_address and formatted_address != eventData:
            evt = SpiderFootEvent(
                "PHYSICAL_ADDRESS",
                formatted_address,
                self.__name__,
                event
            )
            self.notifyListeners(evt)

# End of sfp_googlemaps class
