# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_seon
# Purpose:      Spiderfoot plugin to query seon.io to gather intelligence about
#               IP Addresses, email addresses, and phone numbers.
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     08/02/2021
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_seon(SpiderFootPlugin):

    meta = {
        'name': "Seon",
        'summary': "Queries seon.io to gather intelligence about IP Addresses, email addresses, and phone numbers",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Real World"],
        'dataSource': {
            'website': "https://seon.io/",
            'model': "COMMERCIAL_ONLY",
            'references': [
                "https://docs.seon.io/api-reference/introduction",
                "https://docs.seon.io/api-reference/ip-api",
                "https://docs.seon.io/api-reference/email-api",
                "https://docs.seon.io/api-reference/phone-api",
            ],
            'apiKeyInstructions': [
                "Visit https://seon.io/",
                "Register an account",
                "Log in to the SEON Admin Panel",
                "Your license key is listed on the Organization page",
                "It is sent in the X-API-KEY header, see https://docs.seon.io/api-reference/introduction",
            ],
            'favIcon': "https://seon.io/favicon.ico",
            'logo': "https://seon.io/favicon.ico",
            'description': "SEON Fraud Prevention tools help organisations reduce "
            "the costs and resources lost to fraud. Spot fake accounts, slash manual reviews and cut chargebacks now.",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'fraud_threshold': 80,
        'api_endpoint': 'https://api.seon.io',
    }

    # Option descriptions
    optdescs = {
        'api_key': "seon.io API Key",
        'fraud_threshold': 'Minimum fraud score for target to be marked as malicious (0-100)',
        'api_endpoint': "SEON API base URL. Accounts in the US, Middle East or APAC environment use "
        "https://api.us-east-1-main.seon.io, https://api.me-central-1-main.seon.io or https://api.ap-southeast-1-main.seon.io.",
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
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "EMAILADDR",
            "PHONE_NUMBER"
        ]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return [
            "GEOINFO",
            "PHYSICAL_COORDINATES",
            "MALICIOUS_IPADDR",
            "TCP_PORT_OPEN",
            "TOR_EXIT_NODE",
            "VPN_HOST",
            "PROXY_HOST",
            "MALICIOUS_EMAILADDR",
            "EMAILADDR_DELIVERABLE",
            "EMAILADDR_UNDELIVERABLE",
            "EMAILADDR_DISPOSABLE",
            "EMAILADDR_COMPROMISED",
            "MALICIOUS_PHONE_NUMBER",
            "PROVIDER_TELCO",
            "PHONE_NUMBER_TYPE",
            "RAW_RIR_DATA",
        ]

    def query(self, qry, eventName):
        """Query the current SEON standalone API for an IP address, e-mail address or phone number.

        IP API v1 is a GET with the address in the path; Email API v3 and
        Phone API v2 are POSTs with a JSON body.

        Args:
            qry (str): IP address, e-mail address or phone number
            eventName (str): event type of qry

        Returns:
            dict: the "data" object of the response, or None
        """
        base = str(self.opts['api_endpoint']).rstrip('/') + "/SeonRestService"

        headers = {
            'Accept': "application/json",
            'X-API-KEY': self.opts['api_key']
        }

        postData = None
        if eventName in ['IP_ADDRESS', 'IPV6_ADDRESS']:
            url = f"{base}/ip-api/v1/{qry}"
        elif eventName == "EMAILADDR":
            url = f"{base}/email-api/v3"
            postData = json.dumps({'email': qry})
        elif eventName == "PHONE_NUMBER":
            phone = re.sub(r'[^0-9]', '', qry)
            if not phone:
                self.debug(f"Skipping invalid phone number {qry}")
                return None
            url = f"{base}/phone-api/v2"
            postData = json.dumps({'phone': phone})
        else:
            return None

        if postData:
            headers['Content-Type'] = "application/json"

        res = self.sf.fetchUrl(
            url,
            headers=headers,
            postData=postData,
            timeout=30,
            useragent=self.opts['_useragent']
        )

        # fetchUrl returns None for a URL it cannot use, e.g. an api_endpoint without https://
        if not res:
            self.error(f"Invalid seon.io API endpoint: {self.opts['api_endpoint']}")
            self.errorState = True
            return None

        try:
            data = json.loads(res['content']) if res['content'] else None
        except Exception as e:
            data = None
            if res['code'] == '200':
                self.error(f"Error processing JSON response from seon.io: {e}")
                return None

        error = ''
        if isinstance(data, dict) and isinstance(data.get('error'), dict):
            error = data['error'].get('message') or ''

        if res['code'] in ['401', '403']:
            self.error(f"seon.io rejected the API key: {error or res['code']}")
            self.errorState = True
            return None

        if res['code'] == '429':
            self.error("You are being rate-limited by seon.io")
            return None

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from seon.io {error}".rstrip())
            return None

        if not isinstance(data, dict):
            self.debug(f"No results from seon.io for {qry}")
            return None

        if data.get('success') is False:
            self.error(f"seon.io returned an error for {qry}: {error}")
            return None

        resultSet = data.get('data')
        if not isinstance(resultSet, dict) or not resultSet:
            return None

        return resultSet

    def score(self, value):
        try:
            return float(value)
        except (TypeError, ValueError):
            return None

    def emit(self, eventType, data, event):
        evt = SpiderFootEvent(eventType, data, self.__name__, event)
        self.notifyListeners(evt)

    def handleIp(self, eventData, resultSet, event):
        dataFound = False

        score = self.score(resultSet.get('score'))
        if score is not None and score >= self.opts['fraud_threshold']:
            self.emit("MALICIOUS_IPADDR", f"SEON [{eventData}]\n - FRAUD SCORE: {resultSet.get('score')}", event)
            dataFound = True

        if resultSet.get('tor'):
            self.emit("TOR_EXIT_NODE", eventData, event)
            dataFound = True

        if resultSet.get('vpn'):
            self.emit("VPN_HOST", eventData, event)
            dataFound = True

        if resultSet.get('web_proxy') or resultSet.get('public_proxy'):
            self.emit("PROXY_HOST", eventData, event)
            dataFound = True

        if resultSet.get('country'):
            location = ', '.join(filter(None, [resultSet.get('city'), resultSet.get('state_prov'), resultSet.get('country')]))
            self.emit('GEOINFO', location, event)
            dataFound = True

            if resultSet.get('latitude') is not None and resultSet.get('longitude') is not None:
                self.emit('PHYSICAL_COORDINATES', f"{resultSet.get('latitude')}, {resultSet.get('longitude')}", event)

        for port in resultSet.get('open_ports') or []:
            self.emit('TCP_PORT_OPEN', f"{eventData}:{port}", event)
            dataFound = True

        return dataFound

    def handleEmail(self, eventData, resultSet, event):
        dataFound = False

        riskScores = resultSet.get('risk_scores') or {}
        score = self.score(riskScores.get('global_network_score'))
        if score is not None and score >= self.opts['fraud_threshold']:
            self.emit("MALICIOUS_EMAILADDR", f"SEON [{eventData}]\n - FRAUD SCORE: {riskScores.get('global_network_score')}", event)
            dataFound = True

        emailDetails = resultSet.get('email_details') or {}
        deliverable = emailDetails.get('deliverable')
        if deliverable is True:
            self.emit("EMAILADDR_DELIVERABLE", eventData, event)
            dataFound = True
        elif deliverable is False:
            self.emit("EMAILADDR_UNDELIVERABLE", eventData, event)
            dataFound = True

        domainDetails = resultSet.get('email_domain_details') or {}
        if domainDetails.get('disposable'):
            self.emit("EMAILADDR_DISPOSABLE", eventData, event)
            dataFound = True

        breachDetails = resultSet.get('breach_details') or {}
        for breach in breachDetails.get('breaches') or []:
            if not isinstance(breach, dict):
                continue
            self.emit("EMAILADDR_COMPROMISED", f"{eventData} [{breach.get('name') or 'Unknown'}]", event)
            dataFound = True

        return dataFound

    def handlePhone(self, eventData, resultSet, event):
        dataFound = False

        riskScores = resultSet.get('risk_scores') or {}
        score = self.score(riskScores.get('global_network_score'))
        if score is not None and score >= self.opts['fraud_threshold']:
            self.emit("MALICIOUS_PHONE_NUMBER", f"SEON [{eventData}]\n - FRAUD SCORE: {riskScores.get('global_network_score')}", event)
            dataFound = True

        carrierDetails = resultSet.get('provider_carrier_details') or {}
        if carrierDetails.get('type'):
            self.emit("PHONE_NUMBER_TYPE", carrierDetails.get('type'), event)
            dataFound = True

        if carrierDetails.get('carrier'):
            self.emit("PROVIDER_TELCO", carrierDetails.get('carrier'), event)
            dataFound = True

        return dataFound

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_seon but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        resultSet = self.query(eventData, eventName)
        if resultSet is None:
            return

        if eventName in ['IP_ADDRESS', 'IPV6_ADDRESS']:
            dataFound = self.handleIp(eventData, resultSet, event)
        elif eventName == "EMAILADDR":
            dataFound = self.handleEmail(eventData, resultSet, event)
        else:
            dataFound = self.handlePhone(eventData, resultSet, event)

        if dataFound:
            self.emit('RAW_RIR_DATA', json.dumps(resultSet), event)

# End of sfp_seon class
