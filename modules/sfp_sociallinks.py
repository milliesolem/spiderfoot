# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_sociallinks
# Purpose:     Spiderfoot plugin to query SocialLinks.io to gather intelligence
#              from social media platforms and dark web.
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     20/02/2021
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_sociallinks(SpiderFootPlugin):

    meta = {
        'name': "Social Links",
        'summary': "Queries SocialLinks.io to gather intelligence from social media platforms and dark web.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Real World"],
        'dataSource': {
            'website': "https://sociallinks.io/",
            'model': "COMMERCIAL_ONLY",
            'references': [
                "https://sl-api-docs.readthedocs.io/",
                "https://github.com/SocialLinks-IO/sociallinks-api"
            ],
            'apiKeyInstructions': [
                "Visit https://sociallinks.io/products/sl-api",
                "Request trial or commercial access",
                "Social Links support sends you an API key and the API domain to use with it",
                "Set the API key, and the API domain if it is not osint.rest"
            ],
            'favIcon': "https://static.tildacdn.com/tild6563-6633-4533-b362-663333656461/favicon.ico",
            'logo': "https://static.tildacdn.com/tild3935-6136-4330-b561-643034663032/LogoSL.svg",
            'description': "Social Links provides instruments for OSINT methods "
            "that are used by the world's leading investigation and law enforcement agencies",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'api_domain': 'osint.rest',
        'alias_search': False,
    }

    # Option descriptions
    optdescs = {
        'api_key': "Social Links API Key",
        'api_domain': "Social Links API domain that came with your API key.",
        'alias_search': "Also search about 3000 sites for accounts using each USERNAME (the maigret_search method; costs extra API points).",
    }

    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return [
            "USERNAME",
            "EMAILADDR",
            "PHONE_NUMBER"
        ]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return [
            "GEOINFO",
            "SOCIAL_MEDIA",
            "HUMAN_NAME",
            "JOB_TITLE",
            "COMPANY_NAME",
            "PHONE_NUMBER",
            "USERNAME",
            "ACCOUNT_EXTERNAL_OWNED",
            "RAW_RIR_DATA"
        ]

    def query(self, method, params, timeout=60):
        domain = str(self.opts['api_domain'] or 'osint.rest').strip().rstrip('/')
        if "://" in domain:
            domain = domain.split("://", 1)[1]

        headers = {
            'Accept': "application/json",
            'Authorization': self.opts['api_key']
        }

        res = self.sf.fetchUrl(
            f"https://{domain}/api/{method}?{urllib.parse.urlencode(params)}",
            headers=headers,
            timeout=timeout,
            useragent=self.opts['_useragent']
        )

        if res['code'] in ["401", "403"]:
            self.error("Social Links rejected the API key (or the API domain does not match it)")
            self.errorState = True
            return None

        if res['code'] == '429':
            self.error("You are being rate-limited by Social Links")
            self.errorState = True
            return None

        if res['code'] == '404':
            self.error(f"Social Links API method not found: {method}")
            return None

        if res['code'] != "200":
            self.error(f"No search results from Social Links ({method}, HTTP {res['code']})")
            return None

        if not res['content']:
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response from Social Links: {e}")
            return None

        # Errors use {"status": "error", "code": 401, "details": "..."}
        if isinstance(data, dict) and data.get('status') == 'error':
            self.error(f"Social Links error for {method}: {data.get('details')}")
            return None

        return data

    def queryTelegram(self, qry, eventName):
        if eventName == "PHONE_NUMBER":
            return self.query("telegram/user_by_phone", {'query': qry})

        return self.query("telegram/user_by_alias", {'query': qry})

    def queryFlickr(self, qry):
        return self.query("flickr/email", {'email': qry})

    def queryLinkedin(self, qry):
        return self.query("linkedin/lookup_by_email/v2", {'query': qry})

    def queryAlias(self, qry):
        # https://sl-api-docs.readthedocs.io/en/latest/methods-examples.html
        return self.query("maigret_search", {'query': qry, 'limit': 100, 'timeout': 110}, timeout=120)

    @staticmethod
    def first(value):
        """The first element of a non-empty list, otherwise None."""
        if isinstance(value, list) and value:
            return value[0]
        return None

    @staticmethod
    def content(value):
        """Flickr wraps fields as {"_content": "..."}."""
        if isinstance(value, dict):
            return value.get('_content')
        return None

    def handleTelegram(self, event, data, wanted):
        resultSet = data.get('result') if isinstance(data, dict) else None
        if not resultSet or not isinstance(resultSet, dict):
            return

        if resultSet.get('first_name') and resultSet.get('last_name'):
            evt = SpiderFootEvent("HUMAN_NAME", f"{resultSet.get('first_name')} {resultSet.get('last_name')}", self.__name__, event)
            self.notifyListeners(evt)

        if wanted == "USERNAME" and resultSet.get('username'):
            evt = SpiderFootEvent("USERNAME", resultSet.get('username'), self.__name__, event)
            self.notifyListeners(evt)

        if wanted == "PHONE_NUMBER" and resultSet.get('phone_number'):
            evt = SpiderFootEvent("PHONE_NUMBER", resultSet.get('phone_number'), self.__name__, event)
            self.notifyListeners(evt)

        evt = SpiderFootEvent('RAW_RIR_DATA', str(resultSet), self.__name__, event)
        self.notifyListeners(evt)

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_sociallinks but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName == "PHONE_NUMBER":
            data = self.queryTelegram(eventData, eventName)
            if data is None:
                return

            self.handleTelegram(event, data, "USERNAME")

        elif eventName == "USERNAME":
            data = self.queryTelegram(eventData, eventName)
            if data is not None:
                self.handleTelegram(event, data, "PHONE_NUMBER")

            if not self.opts['alias_search'] or self.errorState:
                return

            data = self.queryAlias(eventData)
            if not isinstance(data, dict):
                return

            for account in data.get('result') or []:
                if not isinstance(account, dict) or not account.get('url') or not account.get('name'):
                    continue
                evt = SpiderFootEvent("ACCOUNT_EXTERNAL_OWNED",
                                      f"{account['name']} (Category: Social Links)\n<SFURL>{account['url']}</SFURL>",
                                      self.__name__, event)
                self.notifyListeners(evt)

        elif eventName == "EMAILADDR":
            failedModules = 0
            humanNames = list()
            geoInfos = list()

            # Skype was retired by Microsoft on 2025-05-05, so its lookups are gone.
            data = self.queryFlickr(eventData)
            entity = self.first(self.first(data).get('entities')) if isinstance(self.first(data), dict) else None
            resultSet = entity.get('data') if isinstance(entity, dict) else None
            if not isinstance(resultSet, dict):
                failedModules += 1
            else:
                if self.content(resultSet.get('realname')):
                    humanNames.append(self.content(resultSet.get('realname')))
                if self.content(resultSet.get('location')):
                    geoInfos.append(self.content(resultSet.get('location')))
                if self.content(resultSet.get('profileurl')):
                    evt = SpiderFootEvent("SOCIAL_MEDIA", f"Flickr: <SFURL>{self.content(resultSet.get('profileurl'))}</SFURL>", self.__name__, event)
                    self.notifyListeners(evt)

                evt = SpiderFootEvent('RAW_RIR_DATA', str(resultSet), self.__name__, event)
                self.notifyListeners(evt)

            if self.errorState:
                return

            data = self.queryLinkedin(eventData)
            resultSet = self.first(data.get('result')) if isinstance(data, dict) else None
            if not isinstance(resultSet, dict):
                failedModules += 1
            else:
                if resultSet.get('displayName'):
                    humanNames.append(resultSet.get('displayName'))
                if resultSet.get('location'):
                    geoInfos.append(resultSet.get('location'))
                if resultSet.get('companyName'):
                    evt = SpiderFootEvent("COMPANY_NAME", resultSet.get('companyName'), self.__name__, event)
                    self.notifyListeners(evt)
                if resultSet.get('headline'):
                    evt = SpiderFootEvent("JOB_TITLE", resultSet.get('headline'), self.__name__, event)
                    self.notifyListeners(evt)
                if resultSet.get('linkedInUrl'):
                    evt = SpiderFootEvent("SOCIAL_MEDIA", f"LinkedIn: <SFURL>{resultSet.get('linkedInUrl')}</SFURL>", self.__name__, event)
                    self.notifyListeners(evt)

                evt = SpiderFootEvent('RAW_RIR_DATA', str(resultSet), self.__name__, event)
                self.notifyListeners(evt)

            for humanName in dict.fromkeys(humanNames):
                evt = SpiderFootEvent("HUMAN_NAME", humanName, self.__name__, event)
                self.notifyListeners(evt)

            for geoInfo in dict.fromkeys(geoInfos):
                evt = SpiderFootEvent("GEOINFO", geoInfo, self.__name__, event)
                self.notifyListeners(evt)

            if failedModules == 2:
                self.info(f"No data found for {eventData}")
                return

# End of sfp_sociallinks class
