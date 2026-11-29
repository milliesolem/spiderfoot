# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_textmagic
# Purpose:      Spiderfoot module to retrieve phone number type
#               using TextMagic API
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     2020-10-05
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------
import json
import re

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_textmagic(SpiderFootPlugin):

    meta = {
        "name": "TextMagic",
        "summary": "Obtain phone number type from TextMagic API",
        'flags': ["apikey"],
        "useCases": ["Passive"],
        "categories": ["Search Engines"],
        "dataSource": {
            "website": "https://www.textmagic.com/",
            "model": "FREE_AUTH_LIMITED",
            "references": [
                "https://docs.textmagic.com/",
                "https://docs.textmagic.com/#tag/Lookup/operation/doCarrierLookup"
            ],
            "apiKeyInstructions": [
                "Visit https://textmagic.com",
                "Register a free trial account",
                "Visit https://app.textmagic.com/settings/api",
                "Click on 'Add new API Key'",
                "Your API key will be listed beside 'The new API Key is'",
                "Your username is your TextMagic account username"
            ],
            "favIcon": "https://www.textmagic.com/favicon.ico",
            "logo": "https://www.textmagic.com/favicon.ico",
            "description": "TextMagic is a business text-messaging service for sending "
            "notifications, alerts, reminders, confirmations and SMS marketing campaigns.",
        },
    }

    opts = {
        "api_key_username": "",
        "api_key": "",
    }

    optdescs = {
        "api_key_username": "TextMagic API Username",
        "api_key": "TextMagic API Key",
    }

    errorState = False

    def setup(self, sfc, userOpts=None):
        if userOpts is None:
            userOpts = {}
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.opts.update(userOpts)

    def watchedEvents(self):
        return [
            "PHONE_NUMBER"
        ]

    def producedEvents(self):
        return [
            "PHONE_NUMBER_TYPE",
            "PROVIDER_TELCO",
            "RAW_RIR_DATA"
        ]

    def handle_error_response(self, qry, res):
        try:
            error_info = json.loads(res["content"])
        except Exception:
            error_info = None
        if isinstance(error_info, dict):
            error_message = error_info.get("message")
        else:
            error_message = None
        if error_message:
            error_str = f", message {error_message}"
        else:
            error_str = ""
        self.error(f"Failed to get results for {qry}, code {res['code']}{error_str}")

        # Bad credentials will fail every lookup of the scan
        if res["code"] in ["401", "403"]:
            self.errorState = True

    def queryPhoneNumber(self, qry):
        headers = {
            'X-TM-Username': self.opts['api_key_username'],
            'X-TM-Key': self.opts['api_key']
        }

        # The lookup takes E.164 digits (e.g. 447860021130) in the path.
        phone = re.sub(r'[^0-9]', '', qry)
        if not phone:
            self.debug(f"Skipping invalid phone number {qry}")
            return None

        res = self.sf.fetchUrl(
            f"https://rest.textmagic.com/api/v2/lookups/{phone}",
            headers=headers,
            timeout=self.opts["_fetchtimeout"],
            useragent="SpiderFoot",
        )

        if res["code"] != "200":
            self.handle_error_response(qry, res)
            return None

        if res['content'] is None:
            self.info(f"No TextMagic info found for {qry}")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from TextMagic: {e}")
            return None

        if not isinstance(data, dict):
            return None

        return data

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "" or self.opts["api_key_username"] == "":
            self.error(
                f"You enabled {self.__class__.__name__} but did not set an API Username/Key!"
            )
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        data = self.queryPhoneNumber(event.data)

        if data is None:
            return

        if data.get("valid") is False:
            self.debug(f"TextMagic reports {eventData} is not a valid phone number")
            return

        phoneNumberType = data.get("type")
        carrier = data.get("carrier")

        if not phoneNumberType and not carrier:
            return

        evt = SpiderFootEvent("RAW_RIR_DATA", json.dumps(data), self.__name__, event)
        self.notifyListeners(evt)

        if phoneNumberType:
            evt = SpiderFootEvent("PHONE_NUMBER_TYPE", phoneNumberType, self.__name__, event)
            self.notifyListeners(evt)

        if carrier:
            evt = SpiderFootEvent("PROVIDER_TELCO", carrier, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_textmagic class
