# -------------------------------------------------------------------------------
# Name:         sfp_builtwith
# Purpose:      Query builtwith.com using their API.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     10/08/2017
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_builtwith(SpiderFootPlugin):

    meta = {
        'name': "BuiltWith",
        'summary': "Query BuiltWith.com's Domain API for information about your target's web technology stack, e-mail addresses and more.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://builtwith.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://api.builtwith.com/domain-api",
                "https://api.builtwith.com/relationships-api",
                "https://api.builtwith.com/errorCodes",
                "https://kb.builtwith.com/"
            ],
            'apiKeyInstructions': [
                "Visit https://api.builtwith.com/",
                "Register an account and buy Domain API and Relationships API credits",
                "Navigate to https://api.builtwith.com/domain-api",
                "The API key is shown under 'Authentication' once logged in"
            ],
            'favIcon': "https://builtwith.com/favicon.ico",
            'logo': "https://builtwith.com/favicon.ico",
            'description': "Build lists of websites from our database of 38,701+ web technologies and over a quarter of a billion websites showing "
            "which sites use shopping carts, analytics, hosting and many more. "
            "Filter by location, traffic, vertical and more.\n"
            "Know your prospects platform before you talk to them. "
            "Improve your conversions with validated market adoption.\n"
            "Get advanced technology market share information and country based analytics for all web technologies.",
        }
    }

    # Default options
    opts = {
        "api_key": "",
        "maxage": 30
    }

    # Option descriptions
    optdescs = {
        "api_key": "Builtwith.com Domain API key.",
        "maxage": "The maximum age of the data returned, in days, in order to be considered valid."
    }

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["DOMAIN_NAME"]

    # What events this module produces
    def producedEvents(self):
        return ["INTERNET_NAME", "EMAILADDR", "EMAILADDR_GENERIC", "AFFILIATE_EMAILADDR",
                "RAW_RIR_DATA", "WEBSERVER_TECHNOLOGY", "PHONE_NUMBER", "DOMAIN_NAME",
                "CO_HOSTED_SITE", "IP_ADDRESS", "WEB_ANALYTICS_ID",
                "AFFILIATE_INTERNET_NAME", "AFFILIATE_DOMAIN_NAME"]

    # Parse a BuiltWith API reply
    # https://api.builtwith.com/errorCodes
    def parseApiResponse(self, res: dict):
        if not res:
            self.error("No response from BuiltWith.")
            return None

        if res['code'] == "404":
            return None

        if res['code'] in ["401", "402", "403", "429"]:
            self.error(f"BuiltWith API key rejected or usage limits exceeded (HTTP {res['code']}).")
            self.errorState = True
            return None

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from BuiltWith.")
            return None

        if not res['content']:
            return None

        try:
            data = json.loads(res['content'].lstrip('\ufeff'))
        except Exception as e:
            self.error(f"Error processing JSON response from builtwith.com: {e}")
            return None

        if not isinstance(data, dict):
            return None

        for error in data.get('Errors') or []:
            if not isinstance(error, dict):
                continue

            code = error.get('Code')
            message = error.get('Message', 'Unknown error')

            # -2: API key is wrong, -3: out of API credits
            if code in [-2, -3]:
                self.error(f"BuiltWith API error: {message}")
                self.errorState = True
                return None

            self.debug(f"BuiltWith API error {code}: {message}")

        return data

    # Relationships API: other domains sharing identifiers with the target
    # https://api.builtwith.com/relationships-api
    def queryRelationships(self, t):
        relationships = list()
        page = 1

        # Ten pages (up to 10,000 matches) at most
        for _ in range(10):
            params = urllib.parse.urlencode({
                'KEY': self.opts['api_key'],
                'LOOKUP': t,
                'IP': 'yes',
                'PAGE': page,
            })

            res = self.sf.fetchUrl(f"https://api.builtwith.com/rv5/api.json?{params}",
                                   timeout=self.opts['_fetchtimeout'], useragent="SpiderFoot")

            data = self.parseApiResponse(res)
            if not data:
                break

            items = data.get('Relationships')
            if not isinstance(items, list):
                break

            relationships.extend([r for r in items if isinstance(r, dict)])

            # Follow next_page as PAGE while more_results is true; next_page 0 means finished
            try:
                next_page = int(data.get('next_page') or 0)
            except (TypeError, ValueError):
                next_page = 0

            if not data.get('more_results') or next_page <= page or self.checkForStop():
                break

            page = next_page

        if not relationships:
            return None

        return relationships

    # Domain API: technology stack and meta data
    # https://api.builtwith.com/domain-api
    def queryDomainInfo(self, t):
        params = urllib.parse.urlencode({
            'KEY': self.opts['api_key'],
            'LOOKUP': t,
        })

        res = self.sf.fetchUrl(f"https://api.builtwith.com/v26/api.json?{params}",
                               timeout=self.opts['_fetchtimeout'], useragent="SpiderFoot")

        data = self.parseApiResponse(res)
        if not data:
            return None

        results = data.get('Results')
        if not isinstance(results, list) or not results or not isinstance(results[0], dict):
            return None

        return results[0]

    def emitEmail(self, email, event):
        if not SpiderFootHelpers.validEmail(email):
            return

        mail_domain = email.lower().split('@')[1]
        if not self.getTarget().matches(mail_domain, includeChildren=True):
            evttype = "AFFILIATE_EMAILADDR"
        elif email.split("@")[0] in self.opts['_genericusers'].split(","):
            evttype = "EMAILADDR_GENERIC"
        else:
            evttype = "EMAILADDR"

        e = SpiderFootEvent(evttype, email, self.__name__, event)
        self.notifyListeners(e)

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_builtwith but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        agelimit = int(time.time() * 1000) - (86400000 * self.opts['maxage'])

        data = self.queryDomainInfo(eventData)
        if data is not None:
            meta = data.get('Meta')
            if isinstance(meta, dict):
                emails = list()

                for nb in meta.get("Names") or []:
                    if not isinstance(nb, dict):
                        continue

                    if nb.get('Name'):
                        e = SpiderFootEvent("RAW_RIR_DATA", "Possible full name: " + nb['Name'],
                                            self.__name__, event)
                        self.notifyListeners(e)

                    if nb.get('Email') and nb['Email'] not in emails:
                        emails.append(nb['Email'])

                for email in meta.get("Emails") or []:
                    if email and isinstance(email, str) and email not in emails:
                        emails.append(email)

                for email in emails:
                    self.emitEmail(email, event)

                phones = list()
                for phone in meta.get("Telephones") or []:
                    if not phone or not isinstance(phone, str):
                        continue
                    phone = phone.replace("-", "").replace("(", "").replace(")", "").replace(" ", "")
                    if phone not in phones:
                        phones.append(phone)
                        e = SpiderFootEvent("PHONE_NUMBER", phone, self.__name__, event)
                        self.notifyListeners(e)

            result = data.get("Result")
            paths = result.get('Paths') if isinstance(result, dict) else None

            hosts = dict()
            techs = list()

            for p in paths or []:
                if not isinstance(p, dict):
                    continue

                ev = None
                subdomain = p.get("SubDomain")
                if subdomain:
                    h = subdomain + "." + eventData
                    if h not in hosts:
                        ev = SpiderFootEvent("INTERNET_NAME", h, self.__name__, event)
                        self.notifyListeners(ev)
                        if self.sf.isDomain(h, self.opts['_internettlds']):
                            evt = SpiderFootEvent("DOMAIN_NAME", h, self.__name__, event)
                            self.notifyListeners(evt)
                        hosts[h] = ev
                    ev = hosts[h]

                # If we have a subdomain, let's get its tech info
                # and associate it with the subdomain event.
                src = ev or event
                for t in p.get("Technologies") or []:
                    if not isinstance(t, dict) or not t.get("Name"):
                        continue

                    if (t.get("LastDetected") or 0) < agelimit:
                        self.debug("Data found too old, skipping.")
                        continue

                    if (src.data, t["Name"]) in techs:
                        continue
                    techs.append((src.data, t["Name"]))

                    e = SpiderFootEvent("WEBSERVER_TECHNOLOGY", t["Name"],
                                        self.__name__, src)
                    self.notifyListeners(e)

        if self.checkForStop():
            return

        data = self.queryRelationships(eventData)
        if data is None:
            return

        seen = list()
        # Identifiers can span pages: merge them by Type/Value, so matches
        # on a later page hang off the identifier event already emitted.
        identifiers = dict()
        affiliates = list()

        for r in data:
            if "Domain" not in r or "Identifiers" not in r:
                self.debug("Data returned not in the format requested.")
                continue

            if str(r['Domain']).lower() != eventData.lower():
                self.debug("Data returned doesn't match data requested, skipping.")
                continue

            for i in r['Identifiers'] or []:
                if not isinstance(i, dict) or "Last" not in i or "Type" not in i or "Value" not in i:
                    self.debug("Data returned not in the format requested.")
                    continue

                if (i['Last'] or 0) < agelimit:
                    self.debug("Data found too old, skipping.")
                    continue

                evttype = None
                # Related through shared IP
                if str(i['Type']).lower() == "ip":
                    if self.sf.validIP(i['Value']):
                        val = i['Value']
                        evttype = "IP_ADDRESS"
                    else:
                        val = str(i['Value']).strip(".")
                        if self.getTarget().matches(val):
                            evttype = "INTERNET_NAME"
                        else:
                            evttype = "CO_HOSTED_SITE"

                    if (evttype, val) in seen:
                        continue
                    seen.append((evttype, val))

                    # Create the name/co-host
                    e = SpiderFootEvent(evttype, val, self.__name__, event)
                    self.notifyListeners(e)
                    continue

                # Related through shared analytics ID
                txt = str(i['Type']) + ": " + str(i['Value'])
                e = identifiers.get(txt)
                if e is None:
                    e = SpiderFootEvent("WEB_ANALYTICS_ID", txt, self.__name__, event)
                    self.notifyListeners(e)
                    identifiers[txt] = e

                for m in i.get('Matches') or []:
                    if not isinstance(m, dict) or not m.get("Domain"):
                        continue

                    domain = str(m['Domain']).lower()
                    if self.getTarget().matches(domain):
                        continue

                    if (txt, domain) in affiliates:
                        continue
                    affiliates.append((txt, domain))

                    evt = SpiderFootEvent("AFFILIATE_INTERNET_NAME", domain, self.__name__, e)
                    self.notifyListeners(evt)

                    if self.sf.isDomain(domain, self.opts['_internettlds']):
                        evt = SpiderFootEvent("AFFILIATE_DOMAIN_NAME", domain, self.__name__, e)
                        self.notifyListeners(evt)

# End of sfp_builtwith class
