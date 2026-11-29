# -------------------------------------------------------------------------------
# Name:        sfp_fullcontact
# Purpose:     Gather domain and e-mail information from FullContact.com API.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     06/02/2018
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
from datetime import datetime

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_fullcontact(SpiderFootPlugin):

    meta = {
        'name': "FullContact",
        'summary': "Gather domain and e-mail information from FullContact.com API.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://www.fullcontact.com",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://docs.fullcontact.com/docs/getting-started-with-enrich-1",
                "https://docs.fullcontact.com/docs/company-enrich-overview",
                "https://docs.fullcontact.com/docs/person-insights-bundles",
                "https://docs.fullcontact.com/changelog/key-people-v2-company-apis-v3-company-name-lookup-deprecated"
            ],
            'apiKeyInstructions': [
                "Visit https://platform.fullcontact.com/register",
                "Register an account",
                "Navigate to the 'API Keys' menu",
                "Click on 'Generate New API Key' and give it a name",
                "Copy the key; it is only shown once"
            ],
            'favIcon': "https://www.google.com/s2/favicons?domain=https://www.fullcontact.com/",
            'logo': "https://www.google.com/s2/favicons?domain=https://www.fullcontact.com/",
            'description': "Connecting data. Consolidating identities. Applying insights. Amplifying media reach. "
            "We provide person-centered identity resolution to improve your customer interactions with a simple, "
            "real-time API integration.\n"
            "FullContact is a privacy-safe Identity Resolution company building trust between people and brands. "
            "We deliver the capabilities needed to create tailored customer experiences by unifying data and "
            "applying insights in the moments that matter.",
        }
    }

    opts = {
        "api_key": "",
        "max_age_days": "365"
    }

    optdescs = {
        "api_key": "FullContact.com API key.",
        "max_age_days": "Maximum number of age in days for a record before it's considered invalid and not reported."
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
        return ["DOMAIN_NAME", "EMAILADDR"]

    def producedEvents(self):
        return [
            "EMAILADDR",
            "EMAILADDR_GENERIC",
            "RAW_RIR_DATA",
            "PHONE_NUMBER",
            "GEOINFO",
            "PHYSICAL_ADDRESS"
        ]

    # https://docs.fullcontact.com/docs/getting-started-with-enrich-1
    def query(self, url, data, failcount=0):
        headers = {
            'Authorization': f"Bearer {self.opts['api_key']}",
            'Content-Type': "application/json"
        }

        res = self.sf.fetchUrl(
            url,
            timeout=self.opts['_fetchtimeout'],
            useragent="SpiderFoot",
            postData=json.dumps(data),
            headers=headers
        )

        if not res:
            self.error("No response from FullContact")
            return None

        if res['code'] in ["401", "403"]:
            self.error("API key rejected by FullContact")
            self.errorState = True
            return None

        if res['code'] in ["429", "503"]:
            if failcount >= 3:
                self.error("Throttled or other blocking by FullContact")
                return None

            time.sleep(2)
            return self.query(url, data, failcount + 1)

        if res['code'] == "202":
            self.debug("FullContact queued the lookup, no data available yet.")
            return None

        if res['code'] == "404":
            self.debug("No FullContact record found.")
            return None

        if res['code'] in ["400", "422"]:
            self.debug(f"FullContact rejected the query ({res['code']}).")
            return None

        if res['code'] != "200":
            self.error(f"Unexpected reply from FullContact: {res['code']}")
            return None

        if not res['content']:
            self.error("No content returned from FullContact")
            return None

        try:
            ret = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from FullContact: {e}")
            return None

        if not isinstance(ret, dict):
            return None

        if ret.get("updated") and int(self.opts['max_age_days']) > 0:
            try:
                last_dt = datetime.strptime(str(ret['updated'])[:10], '%Y-%m-%d')
            except ValueError:
                self.debug(f"Unparsable FullContact update date: {ret['updated']}")
                return ret

            last_ts = int(time.mktime(last_dt.timetuple()))
            age_limit_ts = int(time.time()) - (86400 * int(self.opts['max_age_days']))

            if last_ts < age_limit_ts:
                self.debug("FullContact record found but too old.")
                return None

        return ret

    def queryCompany(self, domain):
        url = "https://api.fullcontact.com/v3/company.enrich"

        if not domain:
            return None

        return self.query(url, {"domain": domain})

    def queryPersonByEmail(self, email):
        url = "https://api.fullcontact.com/v3/person.enrich"

        if not email:
            return None

        return self.query(url, {'email': email})

    def queryPersonByName(self, name):
        url = "https://api.fullcontact.com/v3/person.enrich"

        if not name:
            return None

        return self.query(url, {'fullName': name})

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        if self.opts["api_key"] == "":
            self.error(
                f"You enabled {self.__class__.__name__} but did not set an API key!"
            )
            self.errorState = True
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName == "EMAILADDR":
            data = self.queryPersonByEmail(eventData)

            if not data:
                return

            full_name = data.get('fullName')

            if isinstance(full_name, str) and full_name:
                e = SpiderFootEvent("RAW_RIR_DATA", f"Possible full name: {full_name}", self.__name__, event)
                self.notifyListeners(e)

            return

        if eventName == "DOMAIN_NAME":
            data = self.queryCompany(eventData)

            if not data:
                return

            if isinstance(data.get("details"), dict):
                data = data['details']

            if isinstance(data.get("emails"), list):
                for r in data['emails']:
                    email = r.get('value') if isinstance(r, dict) else None

                    if not email or '@' not in email:
                        continue

                    if email.split("@")[0] in self.opts['_genericusers'].split(","):
                        evttype = "EMAILADDR_GENERIC"
                    else:
                        evttype = "EMAILADDR"

                    e = SpiderFootEvent(evttype, email, self.__name__, event)
                    self.notifyListeners(e)

            if isinstance(data.get("phones"), list):
                for r in data['phones']:
                    phone = r.get('value') if isinstance(r, dict) else None

                    if not phone:
                        continue

                    e = SpiderFootEvent("PHONE_NUMBER", phone, self.__name__, event)
                    self.notifyListeners(e)

            if isinstance(data.get("locations"), list):
                for r in data['locations']:
                    if not isinstance(r, dict):
                        continue

                    location = ', '.join([_f for _f in [r.get('city'), r.get('country')] if _f])
                    if location:
                        e = SpiderFootEvent(
                            "GEOINFO",
                            location,
                            self.__name__,
                            event
                        )
                        self.notifyListeners(e)

                    if isinstance(r.get("formatted"), str):
                        # Seems to contain some junk sometimes
                        if len(r['formatted']) > 10:
                            e = SpiderFootEvent(
                                "PHYSICAL_ADDRESS",
                                r['formatted'],
                                self.__name__,
                                event
                            )
                            self.notifyListeners(e)

# End of sfp_fullcontact class
