# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_threatfox
# Purpose:     Check if an IP address is malicious according to ThreatFox.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2021-09-20
# Copyright:   (c) bcoles 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_threatfox(SpiderFootPlugin):

    meta = {
        'name': "ThreatFox",
        'summary': "Check if an IP address is malicious according to ThreatFox.",
        'flags': ["apikey"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'model': "FREE_AUTH_UNLIMITED",
            'references': [
                "https://threatfox.abuse.ch/api/",
                "https://abuse.ch/terms-of-use/",
            ],
            'apiKeyInstructions': [
                "Visit https://auth.abuse.ch/",
                "Log in with X, Google, LinkedIn, GitHub or an e-mail sign-in link",
                "On your profile page, generate a new key in the API Keys section; this is your Auth-Key",
                "The same Auth-Key works for all abuse.ch APIs (ThreatFox, URLhaus, MalwareBazaar)",
            ],
            'website': "https://threatfox.abuse.ch",
            'favIcon': 'https://threatfox.abuse.ch/favicon.ico',
            'logo': "https://threatfox.abuse.ch/images/threatfox_logo.png",
            'description': "ThreatFox is a free platform from abuse.ch with the goal of sharing "
            "indicators of compromise (IOCs) associated with malware with the infosec community, "
            "AV vendors and threat intelligence providers.",
        }
    }

    opts = {
        'api_key': '',
        'checkaffiliates': True
    }

    optdescs = {
        'api_key': "abuse.ch Auth-Key (free, from https://auth.abuse.ch/). Required by the ThreatFox API.",
        'checkaffiliates': "Apply checks to affiliates?"
    }

    API_URL = "https://threatfox-api.abuse.ch/api/v1/"

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "IP_ADDRESS",
            "AFFILIATE_IPADDR"
        ]

    def producedEvents(self):
        return [
            "BLACKLISTED_IPADDR",
            "BLACKLISTED_AFFILIATE_IPADDR",
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
        ]

    def query(self, qry):
        """Query IOCs

        Args:
            qry (str): IP address

        Returns:
            list: IOC records whose IOC is the IP address (alone or as ip:port)
        """
        params = {
            'query': 'search_ioc',
            'search_term': qry,
            # The default is a wildcard search, where 1.2.3.4 also finds 1.2.3.45:80.
            'exact_match': True
        }

        headers = {
            "Accept": "application/json",
            "Auth-Key": self.opts['api_key'],
        }

        res = self.sf.fetchUrl(
            self.API_URL,
            useragent=self.opts['_useragent'],
            timeout=self.opts['_fetchtimeout'],
            headers=headers,
            postData=json.dumps(params)
        )

        time.sleep(1)

        if res['code'] == "429":
            self.error("You are being rate-limited by ThreatFox.")
            self.errorState = True
            return None

        if res['code'] in ["401", "403"]:
            self.error("ThreatFox rejected the Auth-Key; get a valid one from https://auth.abuse.ch/.")
            self.errorState = True
            return None

        if res['code'] != '200':
            self.error(f"Unexpected reply from ThreatFox: {res['code']}")
            self.errorState = True
            return None

        if not res['content']:
            self.debug(f"No response from ThreatFox for: {qry}")
            return None

        try:
            json_result = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response from ThreatFox: {e}")
            return None

        if not isinstance(json_result, dict):
            self.debug("Unexpected response from ThreatFox")
            return None

        query_status = json_result.get('query_status')

        if query_status == 'no_result':
            self.debug(f"No results from ThreatFox for: {qry}")
            return None

        if query_status == 'unknown_auth_key':
            self.error("ThreatFox rejected the Auth-Key; get a valid one from https://auth.abuse.ch/.")
            self.errorState = True
            return None

        if query_status != 'ok':
            self.debug(f"ThreatFox query failed: {query_status}")
            return None

        data = json_result.get('data')

        if not data or not isinstance(data, list):
            self.debug(f"No results from ThreatFox for: {qry}")
            return None

        matches = list()
        for ioc in data:
            if not isinstance(ioc, dict):
                continue
            value = str(ioc.get('ioc') or '')
            if value == qry or value.startswith(f"{qry}:"):
                matches.append(ioc)

        if not matches:
            self.debug(f"No exact IOC matches from ThreatFox for: {qry}")
            return None

        return matches

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {event.module}")

        if not self.opts.get('api_key'):
            self.error(f"You enabled {self.__class__.__name__} but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        if eventName not in self.watchedEvents():
            return

        self.results[eventData] = True

        if eventName == 'IP_ADDRESS':
            malicious_type = 'MALICIOUS_IPADDR'
            blacklist_type = 'BLACKLISTED_IPADDR'
        elif eventName == 'AFFILIATE_IPADDR':
            if not self.opts.get('checkaffiliates', False):
                return
            malicious_type = 'MALICIOUS_AFFILIATE_IPADDR'
            blacklist_type = 'BLACKLISTED_AFFILIATE_IPADDR'
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        data = self.query(eventData)

        if not data:
            return

        url = f"https://threatfox.abuse.ch/browse.php?search=ioc:{eventData}"
        text = f"ThreatFox [{eventData}]\n<SFURL>{url}</SFURL>"

        evt = SpiderFootEvent(malicious_type, text, self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent(blacklist_type, text, self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_threatfox class
