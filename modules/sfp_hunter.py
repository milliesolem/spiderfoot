# -------------------------------------------------------------------------------
# Name:         sfp_hunter
# Purpose:      Query hunter.io using their API.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     22/02/2017
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_hunter(SpiderFootPlugin):

    meta = {
        'name': "Hunter.io",
        'summary': "Check for e-mail addresses and names on hunter.io.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://hunter.io/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://hunter.io/api-documentation/v2#domain-search"
            ],
            'apiKeyInstructions': [
                "Visit https://hunter.io/",
                "Sign up for a free account",
                "Navigate to https://hunter.io/api-keys",
                "The API key is listed under 'API keys'"
            ],
            # hunter.io serves content-hashed icon paths that change on each release.
            'favIcon': "https://www.google.com/s2/favicons?domain=https://hunter.io/",
            'logo': "https://www.google.com/s2/favicons?domain=https://hunter.io/&sz=128",
            'description': "Hunter lets you find email addresses in seconds and connect with the people that matter for your business.\n"
            "The Domain Search lists all the people working in a company with their name "
            "and email address found on the web. With 100+ million email addresses indexed, "
            "effective search filters and scoring, it's the most powerful email-finding tool ever created.",
        }
    }

    # Default options
    opts = {
        "api_key": ""
    }

    # Option descriptions
    optdescs = {
        "api_key": "Hunter.io API key."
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
        return ["DOMAIN_NAME", "INTERNET_NAME"]

    # What events this module produces
    def producedEvents(self):
        return ["EMAILADDR", "EMAILADDR_GENERIC", "RAW_RIR_DATA"]

    # https://hunter.io/api-documentation/v2#domain-search
    def query(self, qry, offset=0, limit=10, failcount=0):
        params = {
            "domain": qry.encode('raw_unicode_escape').decode("ascii", errors='replace'),
            "offset": str(offset),
            "limit": str(limit)
        }

        url = f"https://api.hunter.io/v2/domain-search?{urllib.parse.urlencode(params)}"

        res = self.sf.fetchUrl(
            url,
            timeout=self.opts['_fetchtimeout'],
            useragent="SpiderFoot",
            headers={'X-API-KEY': self.opts['api_key']}
        )

        if not res:
            self.error("No response from hunter.io")
            return None

        # 403 is the per-second rate limit; 429 is the plan's usage limit.
        if res['code'] == "403" and failcount < 2:
            time.sleep(2)
            return self.query(qry, offset, limit, failcount + 1)

        return self.parseApiResponse(res)

    def parseApiResponse(self, res: dict):
        if not res:
            return None

        error_id = None
        try:
            errors = json.loads(res['content']).get('errors')
            if errors:
                error_id = errors[0].get('id')
        except Exception:
            pass

        if res['code'] in ["404", "451"]:
            return None

        if res['code'] == "400":
            if error_id == "pagination_error":
                # Free plans may not page past the first 10 addresses.
                self.debug("hunter.io refused to page further on this plan.")
            else:
                self.error(f"hunter.io rejected the request: {error_id}")
            return None

        if res['code'] == "401":
            self.error("Invalid hunter.io API key.")
            self.errorState = True
            return None

        if res['code'] in ["403", "429"]:
            self.error("hunter.io rate or usage limit reached.")
            self.errorState = True
            return None

        if res['code'] != "200":
            self.error(f"Unexpected reply from hunter.io: {res['code']}")
            return None

        if not res['content']:
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from hunter.io: {e}")
            return None

        if not isinstance(data, dict) or not isinstance(data.get('data'), dict):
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

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_hunter but did not set an API key!")
            self.errorState = True
            return

        limit = 10
        offset = 0
        maxgoal = None

        while True:
            if self.checkForStop():
                return

            data = self.query(eventData, offset, limit)
            if not data:
                return

            if maxgoal is None:
                # Check if we have more results on further pages
                meta = data.get('meta')
                maxgoal = meta.get('results', limit) if isinstance(meta, dict) else limit

            emails = data['data'].get('emails') or list()

            for email in emails:
                if not isinstance(email, dict):
                    continue

                # Notify other modules of what you've found
                em = email.get('value')
                if not em:
                    continue
                if em.split("@")[0] in self.opts['_genericusers'].split(","):
                    evttype = "EMAILADDR_GENERIC"
                else:
                    evttype = "EMAILADDR"

                e = SpiderFootEvent(evttype, em, self.__name__, event)
                self.notifyListeners(e)

                if email.get('first_name') and email.get('last_name'):
                    n = email['first_name'] + " " + email['last_name']
                    e = SpiderFootEvent("RAW_RIR_DATA", "Possible full name: " + n,
                                        self.__name__, event)
                    self.notifyListeners(e)

            offset += len(emails)

            # Stop when every result was fetched or a page came back short.
            if len(emails) < limit or not isinstance(maxgoal, int) or offset >= maxgoal:
                return

# End of sfp_hunter class
