# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_abstractapi
# Purpose:     Search AbstractAPI for domain, phone and IP address information.
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     29/07/2021
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_abstractapi(SpiderFootPlugin):

    meta = {
        'name': "AbstractAPI",
        'summary': "Look up domain, phone and IP address information from AbstractAPI.",
        'flags': ["apikey"],
        'useCases': ["Passive", "Footprint", "Investigate"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://www.abstractapi.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://docs.abstractapi.com/api/company-enrichment",
                "https://docs.abstractapi.com/api/phone-validation",
                "https://docs.abstractapi.com/api/ip-geolocation",
            ],
            'apiKeyInstructions': [
                "Visit https://app.abstractapi.com/users/signup",
                "Register a free account",
                "Visit https://app.abstractapi.com/dashboard",
                "Open the Company Enrichment, Phone Validation and IP Geolocation API pages",
                "Each API has its own private API key, listed on that API's page",
            ],
            'favIcon': "https://app.abstractapi.com/favicon.ico",
            'logo': "https://app.abstractapi.com/logo192.png",
            'description': "Abstract provides powerful APIs to help you enrich any user experience or automate any workflow."
        }
    }

    opts = {
        "companyenrichment_api_key": "",
        "phonevalidation_api_key": "",
        "ipgeolocation_api_key": "",
    }

    optdescs = {
        "companyenrichment_api_key": "AbstractAPI Company Enrichment API key.",
        "phonevalidation_api_key": "AbstractAPI Phone Validation API key.",
        "ipgeolocation_api_key": "AbstractAPI IP Geolocation API key.",
    }

    results = None
    errorState = False
    disabledApis = None

    # Each AbstractAPI product has its own key and quota, so a bad key or an
    # exhausted quota only stops the API it belongs to.
    API_KEYS = {
        'companyenrichment': 'companyenrichment_api_key',
        'phonevalidation': 'phonevalidation_api_key',
        'ipgeolocation': 'ipgeolocation_api_key',
    }

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.errorState = False
        self.disabledApis = set()
        self.results = self.tempStorage()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["DOMAIN_NAME", "PHONE_NUMBER", "IP_ADDRESS", "IPV6_ADDRESS"]

    def producedEvents(self):
        return ["COMPANY_NAME", "SOCIAL_MEDIA", "GEOINFO", "PHYSICAL_COORDINATES", "PHYSICAL_ADDRESS",
                "PHONE_NUMBER", "EMAILADDR", "AFFILIATE_EMAILADDR", "PROVIDER_TELCO", "VPN_HOST",
                "RAW_RIR_DATA"]

    def disableApi(self, api: str = None) -> None:
        """Stop querying one AbstractAPI product, or all of them.

        Args:
            api (str): product name from API_KEYS, or None for every product
        """
        if api is None:
            self.errorState = True
            return

        self.disabledApis.add(api)

        configured = {name for name, opt in self.API_KEYS.items() if self.opts.get(opt)}
        if configured <= self.disabledApis:
            self.errorState = True

    def apiEnabled(self, api: str) -> bool:
        return bool(self.opts.get(self.API_KEYS[api])) and api not in self.disabledApis

    def parseApiResponse(self, res: dict, api: str = None):
        if not res:
            self.error("No response from Abstract API.")
            return None

        # Rate limited to one request per second
        if res['code'] == '429':
            self.error("You are being rate-limited by AbstractAPI.")
            return None

        if res['code'] == '401':
            self.error(f"Unauthorized. Invalid AbstractAPI {api or ''} API key.")
            self.disableApi(api)
            return None

        if res['code'] == '422':
            self.error(f"AbstractAPI {api or ''} usage quota reached. Insufficient API credit.")
            self.disableApi(api)
            return None

        if res['code'] == '500' or res['code'] == '502' or res['code'] == '503':
            self.error(f"AbstractAPI {api or ''} service is unavailable")
            self.disableApi(api)
            return None

        if res['code'] == '204':
            self.debug("No response data for target")
            return None

        if res['code'] != '200':
            self.error(f"Unexpected reply from AbstractAPI: {res['code']}")
            return None

        if res['content'] is None:
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict):
            self.debug("Unexpected JSON response from AbstractAPI")
            return None

        return data

    def queryCompanyEnrichment(self, qry):
        """Enrich domain with company information.

        Args:
            qry (str): domain name

        Returns:
            dict: company information
        """

        api_key = self.opts['companyenrichment_api_key']
        if not api_key:
            return None

        params = urllib.parse.urlencode({
            'api_key': api_key,
            'domain': qry.encode('raw_unicode_escape').decode("ascii", errors='replace'),
        })

        # https://docs.abstractapi.com/api/company-enrichment
        res = self.sf.fetchUrl(
            f"https://companyenrichment.abstractapi.com/v2/?{params}",
            useragent=self.opts['_useragent']
        )

        time.sleep(1)

        if not res:
            self.debug("No response from AbstractAPI Company Enrichment API endpoint")
            return None

        return self.parseApiResponse(res, 'companyenrichment')

    def queryPhoneValidation(self, qry):
        """Verify phone number and enrich with carrier and location information.

        Args:
            qry (str): phone number

        Returns:
            dict: phone number information
        """

        api_key = self.opts['phonevalidation_api_key']
        if not api_key:
            return None

        params = urllib.parse.urlencode({
            'api_key': api_key,
            'phone': qry.encode('raw_unicode_escape').decode("ascii", errors='replace'),
        })

        # https://docs.abstractapi.com/api/phone-validation
        res = self.sf.fetchUrl(
            f"https://phonevalidation.abstractapi.com/v1/?{params}",
            useragent=self.opts['_useragent']
        )

        time.sleep(1)

        if not res:
            self.debug("No response from AbstractAPI Phone Validation API endpoint")
            return None

        return self.parseApiResponse(res, 'phonevalidation')

    def queryIpGeolocation(self, qry):
        """Enrich IP address with geolocation information.

        Args:
            qry (str): IPv4 or IPv6 address

        Returns:
            dict: location information
        """

        api_key = self.opts['ipgeolocation_api_key']
        if not api_key:
            return None

        params = urllib.parse.urlencode({
            'api_key': api_key,
            'ip_address': qry.encode('raw_unicode_escape').decode("ascii", errors='replace'),
        })

        # https://docs.abstractapi.com/api/ip-geolocation
        res = self.sf.fetchUrl(
            f"https://ipgeolocation.abstractapi.com/v1/?{params}",
            useragent=self.opts['_useragent']
        )

        time.sleep(1)

        if not res:
            self.debug("No response from AbstractAPI IP Geolocation API endpoint")
            return None

        return self.parseApiResponse(res, 'ipgeolocation')

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if self.opts["companyenrichment_api_key"] == "" and self.opts["phonevalidation_api_key"] == "" and self.opts["ipgeolocation_api_key"] == "":
            self.error(
                f"You enabled {self.__class__.__name__} but did not set any API keys!"
            )
            self.errorState = True
            return

        if eventName not in self.watchedEvents():
            return

        if eventName == "DOMAIN_NAME":
            if not self.apiEnabled('companyenrichment'):
                self.info(
                    f"No usable API key for Company Enrichment API endpoint. Ignoring {eventData}"
                )
                return

            data = self.queryCompanyEnrichment(eventData)

            if not data:
                return

            # v2 renamed 'name' to 'company_name' and 'locality' to 'city'
            name = data.get('company_name') or data.get('name')
            if not name or not isinstance(name, str):
                return

            if name == 'To Be Confirmed':
                return

            e = SpiderFootEvent("RAW_RIR_DATA", str(data), self.__name__, event)
            self.notifyListeners(e)

            e = SpiderFootEvent("COMPANY_NAME", name, self.__name__, event)
            self.notifyListeners(e)

            networks = [
                ('linkedin_url', 'LinkedIn (Company)'),
                ('facebook_url', 'Facebook'),
                ('twitter_url', 'Twitter'),
                ('instagram_url', 'Instagram'),
            ]
            for field, network in networks:
                url = data.get(field)
                if not url or not isinstance(url, str):
                    continue
                if not url.startswith('http'):
                    url = f"https://{url}"
                e = SpiderFootEvent("SOCIAL_MEDIA", f"{network}: <SFURL>{url}</SFURL>", self.__name__, event)
                self.notifyListeners(e)

            city = data.get('city') or data.get('locality')
            geoinfo = ', '.join(
                filter(None, [city, data.get('state'), data.get('country')])
            )

            if geoinfo:
                e = SpiderFootEvent("GEOINFO", geoinfo, self.__name__, event)
                self.notifyListeners(e)

            street = data.get('street_address')
            if street:
                address = ', '.join(
                    filter(None, [street, city, data.get('state'), data.get('postal_code'), data.get('country')])
                )
                e = SpiderFootEvent("PHYSICAL_ADDRESS", address, self.__name__, event)
                self.notifyListeners(e)

            latitude = data.get('latitude')
            longitude = data.get('longitude')
            if latitude is not None and longitude is not None:
                e = SpiderFootEvent("PHYSICAL_COORDINATES", f"{latitude}, {longitude}", self.__name__, event)
                self.notifyListeners(e)

            for phone in data.get('phone_numbers') or []:
                if phone and isinstance(phone, str):
                    e = SpiderFootEvent("PHONE_NUMBER", phone, self.__name__, event)
                    self.notifyListeners(e)

            for email in data.get('email_addresses') or []:
                if not SpiderFootHelpers.validEmail(email):
                    continue
                mail_domain = email.lower().split('@')[1]
                if self.getTarget().matches(mail_domain):
                    e = SpiderFootEvent("EMAILADDR", email, self.__name__, event)
                else:
                    e = SpiderFootEvent("AFFILIATE_EMAILADDR", email, self.__name__, event)
                self.notifyListeners(e)

        elif eventName == "PHONE_NUMBER":
            if not self.apiEnabled('phonevalidation'):
                self.info(
                    f"No usable API key for Phone Validation API endpoint. Ignoring {eventData}"
                )
                return

            data = self.queryPhoneValidation(eventData)

            if not data:
                return

            valid = data.get('valid')
            if not valid:
                return

            e = SpiderFootEvent("RAW_RIR_DATA", str(data), self.__name__, event)
            self.notifyListeners(e)

            carrier = data.get('carrier')
            if carrier:
                e = SpiderFootEvent("PROVIDER_TELCO", carrier, self.__name__, event)
                self.notifyListeners(e)

            location = data.get('location')
            country = data.get('country')
            country_name = None
            if isinstance(country, dict):
                country_name = country.get('name')

            geoinfo = ', '.join(
                filter(None, [location, country_name])
            )

            if geoinfo:
                e = SpiderFootEvent("GEOINFO", geoinfo, self.__name__, event)
                self.notifyListeners(e)

        elif eventName in ['IP_ADDRESS', 'IPV6_ADDRESS']:
            if not self.apiEnabled('ipgeolocation'):
                self.info(
                    f"No usable API key for IP Geolocation API endpoint. Ignoring {eventData}"
                )
                return

            data = self.queryIpGeolocation(eventData)

            if not data:
                return

            e = SpiderFootEvent("RAW_RIR_DATA", str(data), self.__name__, event)
            self.notifyListeners(e)

            geoinfo = ', '.join(
                [
                    _f for _f in [
                        data.get('city'),
                        data.get('region'),
                        data.get('postal_code'),
                        data.get('country'),
                        data.get('continent'),
                    ] if _f
                ]
            )

            if geoinfo:
                e = SpiderFootEvent("GEOINFO", geoinfo, self.__name__, event)
                self.notifyListeners(e)

            latitude = data.get('latitude')
            longitude = data.get('longitude')
            if latitude is not None and longitude is not None:
                e = SpiderFootEvent("PHYSICAL_COORDINATES", f"{latitude}, {longitude}", self.__name__, event)
                self.notifyListeners(e)

            security = data.get('security')
            if isinstance(security, dict) and security.get('is_vpn'):
                e = SpiderFootEvent("VPN_HOST", eventData, self.__name__, event)
                self.notifyListeners(e)

# End of sfp_abstractapi class
