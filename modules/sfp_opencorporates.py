# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_opencorporates
# Purpose:      SpiderFoot plug-in for retrieving company information from
#               OpenCorporates.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2018-10-21
# Copyright:   (c) bcoles 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import unicodedata
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_opencorporates(SpiderFootPlugin):

    meta = {
        'name': "OpenCorporates",
        'summary': "Look up company information from OpenCorporates.",
        'flags': ["apikey"],
        'useCases': ["Passive", "Footprint", "Investigate"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://opencorporates.com",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://api.opencorporates.com/documentation/API-Reference"
            ],
            'apiKeyInstructions': [
                "An API key is required for every request",
                "Visit https://opencorporates.com/api_accounts/new",
                "Register a new account with an email",
                "Select the plan required (free accounts are available to open data projects)",
                "Navigate to https://opencorporates.com/users/account",
                "The API key is listed under 'API Account'",
            ],
            'favIcon': "https://opencorporates.com/assets/favicons/favicon.png",
            'logo': "https://opencorporates.com/contents/ui/theme/img/oc-logo.svg",
            'description': "The largest open database of companies in the world.\n"
            "As the largest, open database of companies in the world, "
            "our business is making high-quality, official company data openly available. "
            "Data that can be trusted, accessed, analysed and interrogated when and how it’s needed.",
        }
    }

    opts = {
        'api_key': ''
    }

    optdescs = {
        'api_key': 'OpenCorporates.com API key.'
    }

    results = None
    errorState = False

    API_VERSION = '0.4'

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["COMPANY_NAME"]

    def producedEvents(self):
        return ["COMPANY_NAME", "PHYSICAL_ADDRESS", "RAW_RIR_DATA"]

    def request(self, url):
        """Fetch an OpenCorporates API URL and return the 'results' object.

        Args:
            url (str): API URL without the api_token parameter

        Returns:
            dict: results, or None
        """
        sep = '&' if '?' in url else '?'

        res = self.sf.fetchUrl(
            f"{url}{sep}api_token={urllib.parse.quote(self.opts['api_key'])}",
            timeout=60,  # High timeouts as they can sometimes take a while
            useragent=self.opts['_useragent']
        )

        if not res:
            return None

        if res['code'] == "401":
            self.error("Invalid OpenCorporates API key.")
            self.errorState = True
            return None

        if res['code'] == "403":
            # Usage limits are per day and per month, so later requests in
            # this scan would be refused too.
            self.error("OpenCorporates refused the request: API usage limit reached.")
            self.errorState = True
            return None

        if res['code'] == "404":
            return None

        if res['code'] != "200":
            self.debug(f"Unexpected HTTP response code {res['code']} from OpenCorporates")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict) or not isinstance(data.get('results'), dict):
            return None

        return data['results']

    def searchCompany(self, qry):
        """Search for company name

        Args:
            qry (str): company name

        Returns:
            dict: search results
        """

        params = urllib.parse.urlencode({
            'q': qry,
            'format': 'json',
            'order': 'score'
        })

        return self.request(f"https://api.opencorporates.com/v{self.API_VERSION}/companies/search?{params}")

    def retrieveCompanyDetails(self, jurisdiction_code, company_number):
        jurisdiction_code = urllib.parse.quote(str(jurisdiction_code), safe='')
        company_number = urllib.parse.quote(str(company_number), safe='')

        return self.request(f"https://api.opencorporates.com/v{self.API_VERSION}/companies/{jurisdiction_code}/{company_number}")

    @staticmethod
    def normalizeName(name):
        """Normalise a company name for comparison.

        Case, accents, repeated whitespace and the Turkish dotless/dotted i
        are ignored, so "KOÇ HOLDİNG A.Ş." and "Koç Holding A.Ş." compare
        equal; plain lower() turns "İ" into "i" plus a combining dot.

        Args:
            name (str): company name

        Returns:
            str: normalised name
        """
        if not name:
            return ''

        name = name.replace('ı', 'i').replace('İ', 'I')
        name = unicodedata.normalize('NFKD', name)
        name = ''.join(c for c in name if not unicodedata.combining(c))
        return ' '.join(name.casefold().split())

    # Extract company address, previous names, and officer names
    def extractCompanyDetails(self, company, sevt):

        # Extract registered address
        location = company.get('registered_address_in_full')

        if location:
            if len(location) < 3 or len(location) > 100:
                self.debug("Skipping likely invalid location.")
            else:
                registered_address = company.get('registered_address')
                if isinstance(registered_address, dict):
                    country = registered_address.get('country')
                    if country:
                        if not location.endswith(country):
                            location += ", " + country

                location = location.replace("\n", ',')
                self.info("Found company address: " + location)
                e = SpiderFootEvent("PHYSICAL_ADDRESS", location, self.__name__, sevt)
                self.notifyListeners(e)

        # Extract previous company names
        previous_names = company.get('previous_names')

        if previous_names:
            for previous_name in previous_names:
                if not isinstance(previous_name, dict):
                    continue
                p = previous_name.get('company_name')
                if p:
                    self.info("Found previous company name: " + p)
                    e = SpiderFootEvent("COMPANY_NAME", p, self.__name__, sevt)
                    self.notifyListeners(e)

        # Extract officer names. The API wraps each one: [{"officer": {"name": ...}}]
        officers = company.get('officers')

        if officers:
            for officer in officers:
                if not isinstance(officer, dict):
                    continue
                officer = officer.get('officer', officer)
                if not isinstance(officer, dict):
                    continue
                n = officer.get('name')
                if n:
                    self.info("Found company officer: " + n)
                    e = SpiderFootEvent("RAW_RIR_DATA", "Possible full name: " + n, self.__name__, sevt)
                    self.notifyListeners(e)

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts['api_key'] == '':
            self.error(f"You enabled {self.__class__.__name__} but did not set an API key!")
            self.errorState = True
            return

        res = self.searchCompany(f"{eventData}*")

        if res is None:
            self.debug("Found no results for " + eventData)
            return

        companies = res.get('companies')

        if not companies:
            self.debug("Found no results for " + eventData)
            return

        for c in companies:
            if not isinstance(c, dict):
                continue

            company = c.get('company')

            if not company:
                continue

            # Check for match
            name = company.get('name')
            if not name or self.normalizeName(eventData) != self.normalizeName(name):
                continue

            # Retrieve further details; the search result is a subset of them
            jurisdiction_code = company.get('jurisdiction_code')
            company_number = company.get('company_number')

            details = None
            if company_number and jurisdiction_code:
                details = self.retrieveCompanyDetails(jurisdiction_code, company_number)

            if details and isinstance(details.get('company'), dict):
                self.extractCompanyDetails(details['company'], event)
            else:
                self.extractCompanyDetails(company, event)

            if self.errorState:
                return

# End of sfp_opencorporates class
