# -------------------------------------------------------------------------------
# Name:         sfp_clearbit
# Purpose:      Query clearbit.com using their API.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     20/03/2017
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import base64
import json
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_clearbit(SpiderFootPlugin):

    meta = {
        'name': "Clearbit",
        'summary': "Check for names, addresses, domains and more based on lookups of e-mail addresses on clearbit.com.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://clearbit.com/",
            # The free Clearbit platform was discontinued on 2025-04-30; the
            # Enrichment API is only sold to existing Clearbit customers.
            'model': "COMMERCIAL_ONLY",
            'references': [
                "https://dashboard.clearbit.com/docs#enrichment-api-combined-api",
                "https://clearbit.com/changelog/2025-02-13",
                "https://help.clearbit.com/hc/en-us"
            ],
            'apiKeyInstructions': [
                "Clearbit is now part of HubSpot (Breeze Intelligence); the standalone "
                "Enrichment API is only available to existing Clearbit API customers",
                "Log in at https://dashboard.clearbit.com",
                "Navigate to https://dashboard.clearbit.com/api",
                "The API key is listed under 'Your API Key'"
            ],
            'favIcon': "https://clearbit.com/favicon.ico",
            'logo': "https://clearbit.com/favicon-192.png",
            'description': "Clearbit is the marketing data engine for all of your customer interactions. "
            "Deeply understand your customers, identify future prospects, "
            "and personalize every single marketing and sales interaction.\n"
            "Rely on fresh, accurate data with our proprietary real-time lookups. "
            "Then act on new information immediately, with sales alerting and job change notifications.\n"
            "Get company attributes like employee count, technologies used, and industry classification—and "
            "get employee details like role, seniority, and even job change notifications, right at your fingertips.\n"
            "With our dataset and machine learning algorithms, you’ll have all of "
            "the information you need to convert leads and grow your business.",
        }
    }

    opts = {
        "api_key": ""
    }

    optdescs = {
        "api_key": "Clearbit.com API key."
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
        return ["EMAILADDR"]

    def producedEvents(self):
        return [
            "RAW_RIR_DATA",
            "PHONE_NUMBER",
            "PHYSICAL_ADDRESS",
            "GEOINFO",
            "AFFILIATE_INTERNET_NAME",
            "EMAILADDR",
            "EMAILADDR_GENERIC",
            "INTERNET_NAME"
        ]

    def query(self, email: str):
        api_key = self.opts['api_key']

        if isinstance(api_key, str):
            api_key = api_key.encode('utf-8')

        token = base64.b64encode(api_key + ':'.encode('utf-8'))
        headers = {
            'Accept': 'application/json',
            'Authorization': "Basic " + token.decode('utf-8')
        }
        params = {
            'email': email
        }

        # The streaming endpoint blocks until the lookup completes instead of
        # answering 202 (queued) for records that are not cached yet.
        # https://dashboard.clearbit.com/docs#streaming
        res = self.sf.fetchUrl(
            f"https://person-stream.clearbit.com/v2/combined/find?{urllib.parse.urlencode(params)}",
            # Uncached lookups usually take 2-4 seconds, but Clearbit may hold
            # a streaming request open for up to a minute.
            timeout=max(int(self.opts['_fetchtimeout']), 60),
            useragent="SpiderFoot",
            headers=headers
        )

        return self.parseApiResponse(res)

    def parseApiResponse(self, res: dict):
        if not res:
            self.error("No response from Clearbit.")
            return None

        if res['code'] == '404':
            self.debug("No results from Clearbit.")
            return None

        if res['code'] == '202':
            self.debug("Clearbit lookup queued, no data available yet.")
            return None

        if res['code'] == '422':
            self.debug("Clearbit rejected the e-mail address as invalid.")
            return None

        if res['code'] == "401":
            self.error("Invalid Clearbit API key.")
            self.errorState = True
            return None

        if res['code'] == "402":
            self.error("You have exceeded your Clearbit API request quota.")
            self.errorState = True
            return None

        # Rate limit is 600 requests per minute
        # https://dashboard.clearbit.com/docs#rate-limiting
        if res['code'] == '429':
            self.error("You are being rate-limited by Clearbit.")
            return None

        if res['code'] == '500' or res['code'] == '502' or res['code'] == '503':
            self.error("Clearbit service is unavailable.")
            self.errorState = True
            return None

        # Catch all non-200 status codes, and presume something went wrong
        if res['code'] != '200':
            self.error(f"Unexpected reply from Clearbit: {res['code']}")
            self.errorState = True
            return None

        if res['content'] is None:
            return None

        try:
            return json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response from Clearbit: {e}")

        return None

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        if self.opts['api_key'] == "":
            self.error(f"You enabled {self.__class__.__name__} but did not set an API key!")
            self.errorState = True
            return

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        data = self.query(eventData)
        if not isinstance(data, dict):
            return

        # The combined API answers {"person": {...}, "company": {...}};
        # either attribute is null when Clearbit has no record for it.
        person = data.get('person')
        if isinstance(person, dict):
            name = person.get('name') or {}
            full_name = name.get('fullName') if isinstance(name, dict) else None
            if full_name:
                evt = SpiderFootEvent("RAW_RIR_DATA", f"Possible full name: {full_name}", self.__name__, event)
                self.notifyListeners(evt)

            # A person's geo only carries city, state and country.
            geo = person.get('geo')
            if isinstance(geo, dict):
                location = ', '.join(filter(None, [geo.get('city'), geo.get('state'), geo.get('country')]))
                if location:
                    evt = SpiderFootEvent("GEOINFO", location, self.__name__, event)
                    self.notifyListeners(evt)

        company = data.get('company')
        if not isinstance(company, dict):
            return

        for d in company.get('domainAliases') or []:
            if not d:
                continue
            if self.getTarget().matches(d):
                t = "INTERNET_NAME"
            else:
                t = "AFFILIATE_INTERNET_NAME"
            evt = SpiderFootEvent(t, d, self.__name__, event)
            self.notifyListeners(evt)

        site = company.get('site')
        if isinstance(site, dict):
            for p in site.get('phoneNumbers') or []:
                if p:
                    evt = SpiderFootEvent("PHONE_NUMBER", p, self.__name__, event)
                    self.notifyListeners(evt)

            for e in site.get('emailAddresses') or []:
                if not e or '@' not in e:
                    continue
                if e.split("@")[0] in self.opts['_genericusers'].split(","):
                    evttype = "EMAILADDR_GENERIC"
                else:
                    evttype = "EMAILADDR"
                evt = SpiderFootEvent(evttype, e, self.__name__, event)
                self.notifyListeners(evt)

        # The employer's street address.
        company_geo = company.get('geo')
        if isinstance(company_geo, dict):
            location = ', '.join(
                filter(
                    None,
                    [
                        company_geo.get('streetAddress') or ' '.join(filter(None, [company_geo.get('streetNumber'), company_geo.get('streetName')])),
                        company_geo.get('subPremise'),
                        company_geo.get('city'),
                        company_geo.get('postalCode'),
                        company_geo.get('state'),
                        company_geo.get('country')
                    ]
                )
            )

            if location:
                evt = SpiderFootEvent("PHYSICAL_ADDRESS", location, self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_clearbit class
