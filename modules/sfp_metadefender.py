# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_metadefender
# Purpose:     Search MetaDefender API for IP address and domain reputation.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2019-09-21
# Copyright:   (c) bcoles 2019
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_metadefender(SpiderFootPlugin):

    meta = {
        'name': "MetaDefender",
        'summary': "Search MetaDefender API for IP address and domain IP reputation.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://metadefender.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://www.opswat.com/docs/mdcloud/metadefender-cloud-api-v4/ref",
                "https://www.opswat.com/docs/mdcloud/operation/analyzing-ips-with-metadefender-cloud",
                "https://www.opswat.com/docs/mdcloud/integrations/rate-limiting"
            ],
            'apiKeyInstructions': [
                "Visit https://metadefender.com/",
                "Register a free account",
                "Navigate to https://metadefender.com/account",
                "The API key is listed under 'API key'"
            ],
            'favIcon': "https://metadefender.com/favicon-32x32.png",
            'logo': "https://metadefender.com/icons/icon-48x48.png",
            'description': "File Analysis - Analyzing binaries with 30+ anti-malware engines.\n"
            "Heuristic analysis to detect more unknown and targeted attacks.\n"
            "Binary vulnerability data assessment, IP/Domain reputation, Threat Intelligence Feeds",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        # 10 requests / minute for free users
        # 100 requests / minute for paid users
        'delay': 6
    }

    # Option descriptions
    optdescs = {
        'api_key': 'MetaDefender API key.',
        'delay': 'Delay between requests, in seconds.'
    }

    results = None
    errorState = False

    # Initialize module and module options
    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['IP_ADDRESS', 'INTERNET_NAME']

    # What events this module produces
    def producedEvents(self):
        return [
            'MALICIOUS_IPADDR',
            'MALICIOUS_INTERNET_NAME',
            'BLACKLISTED_IPADDR',
            'BLACKLISTED_INTERNET_NAME',
            'GEOINFO'
        ]

    # Query domain REST API
    # https://www.opswat.com/docs/mdcloud/metadefender-cloud-api-v4/ref
    def queryDomain(self, qry):
        headers = {
            'Accept': 'application/json',
            'apikey': self.opts['api_key']
        }
        res = self.sf.fetchUrl('https://api.metadefender.com/v4/domain/' + qry,
                               headers=headers,
                               timeout=15,
                               useragent=self.opts['_useragent'])

        time.sleep(self.opts['delay'])

        return self.parseApiResponse(res)

    # Query ip REST API
    # https://www.opswat.com/docs/mdcloud/metadefender-cloud-api-v4/ref
    def queryIp(self, qry):
        headers = {
            'Accept': 'application/json',
            'apikey': self.opts['api_key']
        }
        res = self.sf.fetchUrl('https://api.metadefender.com/v4/ip/' + qry,
                               headers=headers,
                               timeout=15,
                               useragent=self.opts['_useragent'])

        time.sleep(self.opts['delay'])

        return self.parseApiResponse(res)

    # Parse API response
    def parseApiResponse(self, res: dict):
        if not res:
            self.error("No response from MetaDefender.")
            return None

        if res['code'] == "401":
            self.error("Invalid MetaDefender API key")
            self.errorState = True
            return None

        # https://www.opswat.com/docs/mdcloud/integrations/rate-limiting
        if res['code'] == "429":
            self.error("You are being rate-limited by MetaDefender")
            self.errorState = True
            return None

        if res['code'] == "403":
            self.error("MetaDefender refused the request: the API key has no reputation quota left or no access.")
            self.errorState = True
            return None

        if res['code'] in ["400", "404"]:
            return None

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from MetaDefender.")
            return None

        if res['content'] is None:
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict):
            return None

        return data

    # https://www.opswat.com/docs/mdcloud/operation/analyzing-ips-with-metadefender-cloud
    # status: 0 = allowlisted, 1 = blocklisted, 3 = failed to scan, 5 = unknown
    def blocklistingSources(self, data):
        """Return the lookup_results sources that list the indicator as malicious.

        Args:
            data (dict): IP or domain lookup response

        Returns:
            list: matching source dicts
        """
        res = data.get('lookup_results')
        if not isinstance(res, dict):
            return []

        found = list()
        for m in res.get('sources') or []:
            if not isinstance(m, dict) or not m.get('provider'):
                continue

            if m.get('status') is not None:
                if m.get('status') != 1:
                    continue
            elif not m.get('assessment') or m.get('assessment') == "trustworthy":
                continue

            found.append(m)

        return found

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        if eventData in self.results:
            return

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_metadefender but did not set an API key!")
            self.errorState = True
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventName == 'IP_ADDRESS':
            data = self.queryIp(eventData)

            if data is None:
                self.debug("No matches found for " + eventData)
                return

            geo_info = data.get('geo_info')
            if isinstance(geo_info, dict):
                city = geo_info.get('city') or {}
                country = geo_info.get('country') or {}
                location = ', '.join([_f for _f in [
                    city.get('name') if isinstance(city, dict) else None,
                    country.get('name') if isinstance(country, dict) else None
                ] if _f])
                if location:
                    evt = SpiderFootEvent('GEOINFO', location, self.__name__, event)
                    self.notifyListeners(evt)

            malicious_type = 'MALICIOUS_IPADDR'
            blacklisted_type = 'BLACKLISTED_IPADDR'
        elif eventName == 'INTERNET_NAME':
            data = self.queryDomain(eventData)

            if data is None:
                self.debug("No matches found for " + eventData)
                return

            malicious_type = 'MALICIOUS_INTERNET_NAME'
            blacklisted_type = 'BLACKLISTED_INTERNET_NAME'
        else:
            return

        sources = self.blocklistingSources(data)
        if not sources:
            self.debug("No matches found for " + eventData)
            return

        for m in sources:
            provider = m.get('provider')
            assessment = m.get('assessment')
            descr = f"{provider} [{eventData}]"
            if assessment:
                descr += f"\n - Assessment: {assessment}"

            evt = SpiderFootEvent(malicious_type, descr, self.__name__, event)
            self.notifyListeners(evt)

            evt = SpiderFootEvent(blacklisted_type, descr, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_metadefender class
