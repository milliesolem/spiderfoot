# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_twilio
# Purpose:      Extract data from phone numbers.
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     14/06/2020
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import base64
import json
import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_twilio(SpiderFootPlugin):

    meta = {
        'name': "Twilio",
        'summary': "Obtain the CNAM caller name of US phone numbers from the Twilio Lookup API.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://www.twilio.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://www.twilio.com/docs/lookup/v2-api",
                "https://www.twilio.com/docs/lookup/v2-api/caller-name"
            ],
            'apiKeyInstructions': [
                "Visit https://www.twilio.com",
                "Register a free account",
                "Navigate to https://console.twilio.com/",
                "The API key combination is listed under 'Account SID' and 'Auth Token' in the Account Info panel",
                "Caller Name lookups are billed per request and only return data for US numbers"
            ],
            'favIcon': "https://www.twilio.com/favicon.ico",
            'logo': "https://www.twilio.com/favicon.ico",
            'description': "Twilio is a cloud communications platform as a service company based in San Francisco, California. "
            "Twilio allows software developers to programmatically make and receive phone calls, "
            "send and receive text messages, and perform other communication functions using its web service APIs.",
        }
    }

    opts = {
        'api_key_account_sid': '',
        'api_key_auth_token': ''
    }

    optdescs = {
        'api_key_account_sid': 'Twilio Account SID',
        'api_key_auth_token': 'Twilio Auth Token'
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
        return ["PHONE_NUMBER"]

    def producedEvents(self):
        return ["COMPANY_NAME", "HUMAN_NAME", "RAW_RIR_DATA"]

    # When querying third parties, it's best to have a dedicated function
    # to do so and avoid putting it in handleEvent()
    def queryPhoneNumber(self, phoneNumber):

        token = (base64.b64encode(self.opts['api_key_account_sid'].encode('utf8') + ":".encode('utf-8') + self.opts['api_key_auth_token'].encode('utf-8'))).decode('utf-8')

        headers = {
            'Accept': "application/json",
            'Authorization': "Basic " + token
        }

        # E.164 with the leading '+' URL-encoded, e.g. %2B14159929960
        number = re.sub(r'[^0-9+]', '', phoneNumber)
        if not number.strip('+'):
            self.debug(f"Skipping invalid phone number {phoneNumber}")
            return None

        res = self.sf.fetchUrl(
            f"https://lookups.twilio.com/v2/PhoneNumbers/{urllib.parse.quote(number, safe='')}?Fields=caller_name",
            headers=headers,
            timeout=15,
            useragent=self.opts['_useragent']
        )

        if res['code'] == '400':
            self.error("Bad request.")
            return None

        if res['code'] in ['401', '403']:
            self.error(f"Twilio rejected the Account SID / Auth Token (HTTP {res['code']}).")
            self.errorState = True
            return None

        if res['code'] == '404':
            self.debug("Phone number not found.")
            return None

        if res['code'] == '429':
            self.error("API usage limit reached.")
            return None

        if res['code'] == '503':
            self.error("Service unavailable.")
            return None

        if res['code'] != '200':
            self.error("Could not fetch data.")
            return None

        if not res['content']:
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from Twilio: {e}")
            return None

        if not isinstance(data, dict):
            return None

        return data

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Always check if the API key is set and complain if it isn't, then set
        # self.errorState to avoid this being a continual complaint during the scan.
        if self.opts['api_key_account_sid'] == "" or self.opts['api_key_auth_token'] == "":
            self.error("You enabled sfp_twilio but did not set account sid/auth token")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        data = self.queryPhoneNumber(eventData)

        if data is None:
            return

        if data.get('valid') is False:
            self.debug(f"Twilio reports {eventData} is not a valid phone number")
            return

        callerNameInfo = data.get('caller_name')
        if not isinstance(callerNameInfo, dict):
            self.debug(f"No caller name data for {eventData}")
            return

        if callerNameInfo.get('error_code'):
            self.debug(f"Twilio caller name lookup for {eventData} failed with error {callerNameInfo.get('error_code')}")

        callerName = callerNameInfo.get('caller_name')
        if not callerName:
            return

        evt = SpiderFootEvent("RAW_RIR_DATA", json.dumps(data), self.__name__, event)
        self.notifyListeners(evt)

        # caller_type is BUSINESS, CONSUMER or null
        if callerNameInfo.get('caller_type') == 'CONSUMER':
            evttype = "HUMAN_NAME"
        else:
            evttype = "COMPANY_NAME"

        evt = SpiderFootEvent(evttype, callerName, self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_twilio class
