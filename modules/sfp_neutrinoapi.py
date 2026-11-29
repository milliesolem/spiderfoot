# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_neutrinoapi
# Purpose:     SpiderFoot plug-in to search NeutrinoAPI for IP address info,
#              check IP address reputation, and search for phone location.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2018-11-30
# Copyright:   (c) bcoles 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_neutrinoapi(SpiderFootPlugin):

    meta = {
        'name': "NeutrinoAPI",
        'summary': "Search NeutrinoAPI for phone location information, IP address information, and host reputation.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://www.neutrinoapi.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://www.neutrinoapi.com/api/api-basics/",
                "https://www.neutrinoapi.com/api/api-errors/",
                "https://www.neutrinoapi.com/api/phone-validate/",
                "https://www.neutrinoapi.com/api/ip-info/",
                "https://www.neutrinoapi.com/api/ip-blocklist/",
                "https://www.neutrinoapi.com/api/host-reputation/",
            ],
            'apiKeyInstructions': [
                "Visit https://www.neutrinoapi.com/signup/",
                "Sign up for a free account",
                "Click on 'My Account'",
                "Your user ID and API keys are listed on the account page"
            ],
            'favIcon': "https://www.neutrinoapi.com/favicon.png",
            'logo': "https://www.neutrinoapi.com/favicon.png",
            'description': "Neutrino API - The general-purpose API - Build smarter applications."
        }
    }

    # Default options
    opts = {
        'user_id': '',
        'api_key': '',
        'timeout': 30
    }

    # Option descriptions
    optdescs = {
        'user_id': "NeutrinoAPI user ID.",
        'api_key': "NeutrinoAPI API key.",
        'timeout': "Query timeout, in seconds."
    }

    results = None
    errorState = False
    disabledEndpoints = None

    # Initialize module and module options
    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.__dataSource__ = "NeutrinoAPI"
        self.results = self.tempStorage()
        self.errorState = False
        self.disabledEndpoints = set()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['IP_ADDRESS', 'IPV6_ADDRESS', 'PHONE_NUMBER']

    # What events this module produces
    def producedEvents(self):
        return [
            'RAW_RIR_DATA',
            'BLACKLISTED_IPADDR',
            'MALICIOUS_IPADDR',
            'PROXY_HOST',
            'VPN_HOST',
            'TOR_EXIT_NODE',
            'GEOINFO',
        ]

    # Requests are sent to the current API host with the credentials in
    # headers: https://www.neutrinoapi.com/api/api-basics/
    BASE_URL = "https://neutrinoapi.net"

    ENDPOINTS = ["phone-validate", "ip-info", "ip-blocklist", "host-reputation"]

    # api-error codes after which further requests are pointless
    # https://www.neutrinoapi.com/api/api-errors/
    # 2/31 daily limit, 4 banned, 7 not verified, 16 free plan limit,
    # 19 credit limit, 43 bad credentials, 52 maintenance
    FATAL_API_ERRORS = [2, 4, 7, 16, 19, 31, 43, 52]

    # api-error codes that only concern the endpoint that returned them:
    # 10 no access to this API on the account, 18 this API is deprecated
    ENDPOINT_API_ERRORS = [10, 18]

    def query(self, endpoint: str, params: dict):
        if endpoint in self.disabledEndpoints:
            return None

        res = self.sf.fetchUrl(
            f"{self.BASE_URL}/{endpoint}",
            postData=urllib.parse.urlencode({"output-format": "JSON", **params}),
            headers={
                "User-ID": self.opts['user_id'],
                "API-Key": self.opts['api_key'],
                "Content-Type": "application/x-www-form-urlencoded",
            },
            timeout=self.opts['timeout'],
            useragent=self.opts['_useragent']
        )

        return self.parseApiResponse(res, endpoint)

    # Query the phone-validate REST API
    # https://www.neutrinoapi.com/api/phone-validate/
    def queryPhoneValidate(self, qry):
        return self.query("phone-validate", {"number": qry})

    # Query the ip-info REST API
    # https://www.neutrinoapi.com/api/ip-info/
    def queryIpInfo(self, qry):
        return self.query("ip-info", {"ip": qry})

    # Query the ip-blocklist REST API
    # https://www.neutrinoapi.com/api/ip-blocklist/
    def queryIpBlocklist(self, qry):
        return self.query("ip-blocklist", {"ip": qry, "vpn-lookup": "true"})

    # Query the host-reputation REST API
    # https://www.neutrinoapi.com/api/host-reputation/
    def queryHostReputation(self, qry):
        return self.query("host-reputation", {"host": qry})

    # Parse API response
    def parseApiResponse(self, res: dict, endpoint: str = None):
        if not res:
            self.error("No response from NeutrinoAPI.")
            return None

        # 403 {"api-error": 43, "api-error-msg": "ACCESS DENIED. USER ID OR API KEY INVALID"}
        if res['code'] in ["401", "403"]:
            self.error("Authentication failed")
            self.errorState = True
            return None

        if res['content'] is None:
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict):
            self.error("Unexpected response from NeutrinoAPI.")
            return None

        if data.get('api-error'):
            code = data.get('api-error')
            msg = data.get('api-error-msg') or f"HTTP {res['code']}"
            self.error(f"Error: {msg}")
            if endpoint and code in self.ENDPOINT_API_ERRORS:
                self.disabledEndpoints.add(endpoint)
                if set(self.ENDPOINTS) <= self.disabledEndpoints:
                    self.errorState = True
            elif code in self.FATAL_API_ERRORS or code in self.ENDPOINT_API_ERRORS or "EXCEED" in str(msg):
                self.errorState = True
            return None

        if res['code'] != "200":
            self.error(f"Error: HTTP {res['code']}")
            return None

        return data

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {event.module}")

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_neutrinoapi but did not set an API key!")
            self.errorState = True
            return

        if self.opts['user_id'] == "":
            self.error("You enabled sfp_neutrinoapi but did not set a user ID!")
            self.errorState = True
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        if eventName == 'PHONE_NUMBER':
            data = self.queryPhoneValidate(eventData)

            if not data or not data.get('valid'):
                self.debug("No phone info results found for " + eventData)
                return

            location = data.get('location')
            country = data.get('country')
            parts = [location] if location else []
            if country and country != location:
                parts.append(country)

            if parts:
                evt = SpiderFootEvent("GEOINFO", ', '.join(parts), self.__name__, event)
                self.notifyListeners(evt)
                evt = SpiderFootEvent("RAW_RIR_DATA", str(data), self.__name__, event)
                self.notifyListeners(evt)

            return

        if eventName not in ['IP_ADDRESS', 'IPV6_ADDRESS']:
            return

        data = self.queryIpInfo(eventData)

        if not data:
            self.debug("No IP info results found for " + eventData)
        elif data.get('valid') is False or data.get('is-bogon'):
            self.debug(f"NeutrinoAPI reports {eventData} as invalid or bogon")
        else:
            location = ', '.join(filter(None, [data.get('city'), data.get('region'), data.get('country-code')]))
            if location:
                evt = SpiderFootEvent("GEOINFO", location, self.__name__, event)
                self.notifyListeners(evt)

        if self.errorState:
            return

        data = self.queryIpBlocklist(eventData)

        if not data:
            self.debug("No IP blocklist results found for " + eventData)
        else:
            reported = False

            # With vpn-lookup enabled a plain public VPN address is "listed"
            # too; only report it as malicious when another list holds it.
            blocklists = [b for b in (data.get('blocklists') or []) if b != 'vpn']
            if data.get('is-listed') and (blocklists or 'blocklists' not in data):
                desc = f"NeutrinoAPI - IP Blocklist [{eventData}]"
                if blocklists:
                    desc += f"\nBlocklists: {', '.join(blocklists)}"
                evt = SpiderFootEvent("MALICIOUS_IPADDR", desc, self.__name__, event)
                self.notifyListeners(evt)
                evt = SpiderFootEvent("BLACKLISTED_IPADDR", desc, self.__name__, event)
                self.notifyListeners(evt)
                reported = True

            if data.get('is-proxy'):
                evt = SpiderFootEvent("PROXY_HOST", eventData, self.__name__, event)
                self.notifyListeners(evt)
                reported = True

            if data.get('is-vpn'):
                evt = SpiderFootEvent("VPN_HOST", eventData, self.__name__, event)
                self.notifyListeners(evt)
                reported = True

            if data.get('is-tor'):
                evt = SpiderFootEvent("TOR_EXIT_NODE", eventData, self.__name__, event)
                self.notifyListeners(evt)
                reported = True

            if reported:
                evt = SpiderFootEvent("RAW_RIR_DATA", str(data), self.__name__, event)
                self.notifyListeners(evt)

        if self.errorState:
            return

        data = self.queryHostReputation(eventData)

        if not data:
            self.debug("No host reputation results found for " + eventData)
        elif data.get('is-listed'):
            lists = [rec.get('list-name') for rec in (data.get('lists') or [])
                     if isinstance(rec, dict) and rec.get('is-listed') and rec.get('list-name')]
            desc = f"NeutrinoAPI - Host Reputation [{eventData}]"
            if lists:
                desc += f"\nDNSBLs: {', '.join(lists)}"
            evt = SpiderFootEvent("MALICIOUS_IPADDR", desc, self.__name__, event)
            self.notifyListeners(evt)
            evt = SpiderFootEvent("BLACKLISTED_IPADDR", desc, self.__name__, event)
            self.notifyListeners(evt)
            evt = SpiderFootEvent("RAW_RIR_DATA", str(data), self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_neutrinoapi class
