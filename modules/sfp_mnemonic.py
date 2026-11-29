# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_mnemonic
# Purpose:     SpiderFoot plug-in for retrieving passive DNS information
#              from Mnemonic PassiveDNS API.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2018-10-12
# Copyright:   (c) bcoles 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_mnemonic(SpiderFootPlugin):

    meta = {
        'name': "Mnemonic PassiveDNS",
        'summary': "Obtain Passive DNS information from PassiveDNS.mnemonic.no.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Passive DNS"],
        'dataSource': {
            'website': "https://passivedns.mnemonic.no/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://passivedns.mnemonic.no/",
                "https://api.mnemonic.no/pdns/v3/swagger",
                "https://docs.mnemonic.no/"
            ],
            'favIcon': "https://www.google.com/s2/favicons?domain=https://www.mnemonic.io",
            'logo': "https://www.google.com/s2/favicons?domain=https://www.mnemonic.io",
            'description': "mnemonic helps businesses manage their security risks, "
            "protect their data and defend against cyber threats.\n"
            "Our expert team of security consultants, product specialists, "
            "threat researchers, incident responders and ethical hackers, combined "
            "with our Argus security platform ensures we stay ahead of "
            "advanced cyberattacks and protect our customers from evolving threats.",
        }
    }

    opts = {
        'per_page': 500,
        'max_pages': 2,
        'timeout': 30,
        'maxage': 180,    # 6 months
        'verify': True,
        'cohostsamedomain': False,
        'maxcohost': 100
    }

    optdescs = {
        'per_page': "Maximum number of results per page.",
        'max_pages': "Maximum number of pages of results to fetch.",
        'timeout': "Query timeout, in seconds.",
        'maxage': "The maximum age of the data returned, in days, in order to be considered valid.",
        'verify': "Verify identified domains still resolve to the associated specified IP address.",
        'cohostsamedomain': "Treat co-hosted sites on the same target domain as co-hosting?",
        'maxcohost': "Stop reporting co-hosted sites after this many are found, as it would likely indicate web hosting.",
    }

    cohostcount = 0
    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.cohostcount = 0
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            'IP_ADDRESS',
            'IPV6_ADDRESS',
            'INTERNET_NAME',
            'DOMAIN_NAME'
        ]

    def producedEvents(self):
        return [
            'IP_ADDRESS',
            'IPV6_ADDRESS',
            'INTERNAL_IP_ADDRESS',
            'CO_HOSTED_SITE',
            'INTERNET_NAME',
            'INTERNET_NAME_UNRESOLVED',
            'DOMAIN_NAME'
        ]

    def query(self, qry, limit=500, offset=0):
        """Query the Mnemonic PassiveDNS v3 API.

        Args:
            qry (str): domain name or IP address
            limit (int): Limit the number of returned values.
            offset (int): Skip the initial <offset> number of values in the resultset.

        Returns:
            list: passive DNS records
        """

        params = urllib.parse.urlencode({
            'limit': limit,
            'offset': offset
        })

        res = self.sf.fetchUrl(
            f"https://api.mnemonic.no/pdns/v3/{qry}?{params}",
            timeout=self.opts['timeout'],
            useragent=self.opts['_useragent']
        )

        # Unauthenticated users are limited to 100 requests per minute, and 1000 requests per day.
        time.sleep(0.75)

        if res['content'] is None:
            self.info("No results found for " + qry)
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response from Mnemonic: {e}")
            return None

        if not isinstance(data, dict):
            self.debug("Unexpected response from Mnemonic.")
            return None

        response_code = data.get('responseCode')

        if not response_code:
            self.debug("Error retrieving search results.")
            return None

        if response_code in [402, 429]:
            self.error("Error retrieving search results from Mnemonic: Resource limit exceeded")
            self.errorState = True
            return None

        if response_code != 200:
            self.debug(f"Error retrieving search results: {response_code}")
            return None

        records = data.get('data')
        if not records or not isinstance(records, list):
            self.info(f"No results found for {qry}")
            return None

        self.info(f"Retrieved {data.get('size', len(records))} of {data.get('count', len(records))} results")

        return records

    @staticmethod
    def lastSeen(record):
        """Last time a record was seen, in milliseconds since the epoch.

        For large result sets the API flags records as 'partialResult' and
        zeroes lastSeenTimestamp; lastUpdatedTimestamp is then the best
        remaining indication of when the record was last observed.
        """
        return record.get('lastSeenTimestamp') or record.get('lastUpdatedTimestamp') or 0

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

        position = 0
        max_pages = int(self.opts['max_pages'])
        per_page = int(self.opts['per_page'])
        agelimit = int(time.time() * 1000) - (86400000 * int(self.opts['maxage']))
        self.cohostcount = 0
        cohosts = list()

        while position < (per_page * max_pages):
            if self.checkForStop():
                break

            if self.errorState:
                break

            data = self.query(eventData, limit=per_page, offset=position)

            if data is None:
                self.info(f"No passive DNS data found for {eventData}")
                break

            position += per_page

            for r in data:
                query = r.get('query')
                answer = r.get('answer')
                rrtype = r.get('rrtype')

                if not query or not answer:
                    continue

                if "*" in query or "%" in query:
                    continue

                if self.lastSeen(r) < agelimit:
                    self.debug(f"Record {answer} found for {query} is too old, skipping.")
                    continue

                if eventName in ['IP_ADDRESS', 'IPV6_ADDRESS']:
                    # Records answering with our IP name the hosts that resolve to it.
                    if rrtype in ['a', 'aaaa'] and answer == eventData:
                        if not self.sf.validIP(query) and not self.sf.validIP6(query):
                            cohosts.append(query)
                    continue

                if eventName in ['INTERNET_NAME', 'DOMAIN_NAME']:
                    # Ignore PTR records
                    if rrtype == 'ptr':
                        continue

                    if rrtype == 'cname':
                        if not self.getTarget().matches(query, includeParents=True):
                            continue

                        cohosts.append(query)

                    if self.opts['verify']:
                        continue

                    if rrtype == 'a':
                        if not self.sf.validIP(answer):
                            continue

                        if self.sf.isValidLocalOrLoopbackIp(answer):
                            evt = SpiderFootEvent("INTERNAL_IP_ADDRESS", answer, self.__name__, event)
                        else:
                            evt = SpiderFootEvent("IP_ADDRESS", answer, self.__name__, event)
                        self.notifyListeners(evt)

                    if rrtype == 'aaaa':
                        if not self.sf.validIP6(answer):
                            continue

                        if self.sf.isValidLocalOrLoopbackIp(answer):
                            evt = SpiderFootEvent("INTERNAL_IP_ADDRESS", answer, self.__name__, event)
                        else:
                            evt = SpiderFootEvent("IPV6_ADDRESS", answer, self.__name__, event)
                        self.notifyListeners(evt)

            # A short page means the result set is exhausted.
            if len(data) < per_page:
                break

        for co in sorted(set(cohosts)):
            if self.checkForStop():
                return

            if co in self.results:
                continue

            if eventName in ["IP_ADDRESS", "IPV6_ADDRESS"]:
                if self.opts['verify'] and not self.sf.validateIP(co, eventData):
                    self.debug(f"Host {co} no longer resolves to {eventData}")
                    continue

            if not self.opts['cohostsamedomain'] and self.getTarget().matches(co, includeParents=True):
                if self.opts['verify'] and not self.sf.resolveHost(co) and not self.sf.resolveHost6(co):
                    self.debug(f"Host {co} could not be resolved")
                    evt = SpiderFootEvent("INTERNET_NAME_UNRESOLVED", co, self.__name__, event)
                    self.notifyListeners(evt)
                    continue

                evt = SpiderFootEvent("INTERNET_NAME", co, self.__name__, event)
                self.notifyListeners(evt)

                if self.sf.isDomain(co, self.opts['_internettlds']):
                    evt = SpiderFootEvent("DOMAIN_NAME", co, self.__name__, event)
                    self.notifyListeners(evt)
                continue

            if self.cohostcount < self.opts['maxcohost']:
                evt = SpiderFootEvent("CO_HOSTED_SITE", co, self.__name__, event)
                self.notifyListeners(evt)
                self.cohostcount += 1

# End of sfp_mnemonic class
