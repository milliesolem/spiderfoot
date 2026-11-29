# -------------------------------------------------------------------------------
# Name:        sfp_dehashed
# Purpose:     Gather breach data from Dehashed API.
#
# Author:      <krishnasis@hotmail.com>
#
# Created:     16-01-2021
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_dehashed(SpiderFootPlugin):

    meta = {
        'name': "Dehashed",
        'summary': "Gather breach data from Dehashed API.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Leaks, Dumps and Breaches"],
        'dataSource': {
            'website': "https://www.dehashed.com/",
            'model': "COMMERCIAL_ONLY",
            'references': [
                "https://app.dehashed.com/documentation/api",
                "https://app.dehashed.com/documentation/search-guide"
            ],
            'apiKeyInstructions': [
                "Visit https://app.dehashed.com/register",
                "Register an account and purchase a search subscription and API credits",
                "Visit https://app.dehashed.com/documentation/api",
                "Generate an API V2 key (keys issued for the retired v1 API no longer work)",
            ],
            'favIcon': "https://www.google.com/s2/favicons?domain=https://dehashed.com/",
            'logo': "https://www.google.com/s2/favicons?domain=https://dehashed.com/",
            'description': "Have you been compromised? "
            "DeHashed provides free deep-web scans and protection against credential leaks. "
            "A modern personal asset search engine created for "
            "security analysts, journalists, security companies, "
            "and everyday people to help secure accounts and provide insight on compromised assets. "
            "Free breach alerts & breach notifications.",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'per_page': 10000,
        'max_pages': 2,
        'pause': 1
    }

    # Option descriptions
    optdescs = {
        'api_key': 'Dehashed API V2 key.',
        'per_page': 'Maximum number of results per page. (Max: 10000)',
        'max_pages': 'Maximum number of pages to fetch. (Dehashed serves at most 50,000 results per query)',
        'pause': 'Number of seconds to wait between each API call.'
    }

    # https://app.dehashed.com/documentation/api#searchPaginationHardLimits
    MAX_PER_PAGE = 10000
    MAX_RESULTS = 50000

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
            "DOMAIN_NAME",
            "EMAILADDR"
        ]

    # What events this module produces
    def producedEvents(self):
        return [
            'EMAILADDR',
            'EMAILADDR_COMPROMISED',
            'PASSWORD_COMPROMISED',
            'HASH_COMPROMISED',
            'RAW_RIR_DATA'
        ]

    # Query Dehashed
    # https://app.dehashed.com/documentation/api#generalSearch
    def query(self, event, per_page, start):
        if event.eventType == "EMAILADDR":
            queryString = f"email:{event.data}"
        elif event.eventType == "DOMAIN_NAME":
            queryString = f"email_domain:{event.data}"
        else:
            return None

        headers = {
            'Accept': 'application/json',
            'Content-Type': 'application/json',
            'Dehashed-Api-Key': self.opts['api_key']
        }

        body = json.dumps({
            'query': queryString,
            'page': start,
            'size': per_page,
            'wildcard': False,
            'regex': False,
            'de_dupe': True
        })

        res = None
        for attempt in range(2):
            res = self.sf.fetchUrl("https://api.dehashed.com/v2/search",
                                   postData=body,
                                   headers=headers,
                                   # Pages of up to 10,000 records take a while to serve.
                                   timeout=max(int(self.opts['_fetchtimeout']), 30),
                                   useragent=self.opts['_useragent'],
                                   verify=True)

            time.sleep(self.opts['pause'])

            if not res or res['code'] != "429" or attempt:
                break

            self.debug("Rate limited by Dehashed, retrying in 5 seconds.")
            time.sleep(5)

        return self.parseApiResponse(res)

    def parseApiResponse(self, res: dict):
        if not res:
            self.error("No response from Dehashed.")
            return None

        error = None
        try:
            body = json.loads(res['content'])
            if isinstance(body, dict):
                error = body.get('error')
        except Exception:
            pass

        if res['code'] == "400" and any(w in str(error).lower() for w in ['page', 'pagination', 'size']):
            # Pagination faults only end this query, eg "pagination limit exceeded"
            # or "deep pagination error: pages must be fetched sequentially".
            # https://app.dehashed.com/documentation/api#searchPaginationErrorReference
            self.debug(f"Dehashed rejected the query: {error}")
            return None

        if res['code'] in ["400", "401", "403"]:
            # 400: issue with authentication, 401: no search subscription or
            # API credits, 403: invalid API key or insufficient credits.
            self.error(f"Dehashed rejected the request ({res['code']}): {error or 'invalid API credentials'}")
            self.errorState = True
            return None

        if res['code'] == "429":
            self.error("You are being rate-limited by Dehashed.")
            self.errorState = True
            return None

        if res['code'] != "200":
            self.error(f"Unable to fetch data from Dehashed ({res['code']}).")
            return None

        if res['content'] is None:
            self.debug('No response from Dehashed')
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict):
            return None

        return data

    @staticmethod
    def _values(row: dict, field: str) -> list:
        """v2 entries hold every attribute as a list of strings; v1 used plain strings."""
        val = row.get(field)
        if not val:
            return []
        if isinstance(val, list):
            return [v for v in val if v]
        return [val]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if srcModuleName == self.__name__:
            return

        if eventData in self.results:
            return

        if self.errorState:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_dehashed but did not set an API key!")
            self.errorState = True
            return

        currentPage = 1
        perPage = max(1, min(int(self.opts['per_page']), self.MAX_PER_PAGE))
        maxPages = min(int(self.opts['max_pages']), self.MAX_RESULTS // perPage)

        # Everything already reported for this query, across rows and pages.
        reported = set()
        emailEvents = dict()

        while currentPage <= maxPages:
            if self.checkForStop():
                return

            if self.errorState:
                break

            data = self.query(event, perPage, currentPage)

            if not data:
                return

            entries = data.get('entries')
            if not entries:
                return

            for row in entries:
                if not isinstance(row, dict):
                    continue

                leakSource = row.get('database_name') or 'Unknown'
                passwords = self._values(row, 'password')
                passwordHashes = self._values(row, 'hashed_password')

                for email in self._values(row, 'email'):
                    if not isinstance(email, str):
                        continue
                    email = email.strip()

                    if eventName == "EMAILADDR":
                        if email.lower() != eventData.lower():
                            continue
                        pevent = event
                    else:
                        if not email.lower().endswith(f"@{eventData.lower()}"):
                            continue

                        pevent = emailEvents.get(email.lower())
                        if pevent is None:
                            pevent = SpiderFootEvent("EMAILADDR", email, self.__name__, event)
                            self.notifyListeners(pevent)
                            emailEvents[email.lower()] = pevent

                    # One leak can hold several rows for the same address
                    # (eg different passwords), so dedupe what is emitted
                    # rather than skipping later rows.
                    # Report the address as first seen, whatever case later rows use.
                    addr = pevent.data
                    found = [('EMAILADDR_COMPROMISED', f"{addr} [{leakSource}]")]
                    found += [('PASSWORD_COMPROMISED', f"{addr}:{password} [{leakSource}]") for password in passwords]
                    found += [('HASH_COMPROMISED', f"{addr}:{passwordHash} [{leakSource}]") for passwordHash in passwordHashes]

                    new = [f for f in found if f not in reported]
                    if not new:
                        continue

                    for evttype, evtdata in new:
                        reported.add((evttype, evtdata))
                        evt = SpiderFootEvent(evttype, evtdata, self.__name__, pevent)
                        self.notifyListeners(evt)

                    evt = SpiderFootEvent('RAW_RIR_DATA', str(row), self.__name__, pevent)
                    self.notifyListeners(evt)

            total = data.get('total')
            if not isinstance(total, int) or len(entries) < perPage or currentPage * perPage >= total:
                break

            currentPage += 1

# End of sfp_dehashed class
