# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_botvrij
# Purpose:      Check if a domain or IP address is malicious according to botvrij.eu.
#
# Author:       steve@binarypool.com
#
# Created:     16/05/2020
# Copyright:   (c) Steve Micallef, 2020
# Licence:     MIT
# -------------------------------------------------------------------------------

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_botvrij(SpiderFootPlugin):

    meta = {
        'name': "botvrij.eu",
        'summary': "Check if a domain or IP address is malicious according to botvrij.eu.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://www.botvrij.eu/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://www.botvrij.eu/data/",
            ],
            'description': "Botvrij.eu provides different sets "
                "of open source IOCs that you can use in your "
                "security devices to detect possible malicious activity.\n"
                "The information contains network info (IPs), file hashes,"
                " file paths, domain names, URLs.",
        }
    }

    opts = {
        'checkaffiliates': True,
        'checkcohosts': True,
        'cacheperiod': 18
    }

    optdescs = {
        'checkaffiliates': "Apply checks to affiliates?",
        'checkcohosts': "Apply checks to sites found to be co-hosted on the target's IP?",
        'cacheperiod': "Hours to cache list data before re-fetching."
    }

    # botvrij.eu IOC lists ("value # type - source (event id)" per line).
    # The older /data/blocklist/ CSVs have not been updated since 2021.
    # ip-dst holds C2/destination addresses, ip-src attacker source addresses.
    LIST_URL = "https://www.botvrij.eu/data/ioclist.{}"
    HOST_LISTS = ['domain', 'hostname']
    IP_LISTS = ['ip-dst', 'ip-src']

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
            "INTERNET_NAME",
            "AFFILIATE_INTERNET_NAME",
            "CO_HOSTED_SITE",
            "IP_ADDRESS",
            "AFFILIATE_IPADDR",
        ]

    def producedEvents(self):
        return [
            "BLACKLISTED_INTERNET_NAME",
            "BLACKLISTED_AFFILIATE_INTERNET_NAME",
            "BLACKLISTED_COHOST",
            "BLACKLISTED_IPADDR",
            "BLACKLISTED_AFFILIATE_IPADDR",
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_COHOST",
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
        ]

    def queryBlacklist(self, target, listTypes):
        """Look a host name or IP address up in the given botvrij.eu IOC lists.

        Returns:
            str: URL of the list the target was found in, or None
        """
        for listType in listTypes:
            blacklist = self.retrieveBlacklist(listType)

            if self.errorState:
                return None

            if blacklist and target.lower() in blacklist:
                self.debug(f"{target} found in botvrij.eu {listType} list.")
                return self.LIST_URL.format(listType)

        return None

    def retrieveBlacklist(self, listType):
        cacheName = f"botvrij_{listType}"
        blacklist = self.sf.cacheGet(cacheName, self.opts.get('cacheperiod', 18))

        if blacklist is not None:
            return self.parseBlacklist(blacklist)

        url = self.LIST_URL.format(listType)
        res = self.sf.fetchUrl(
            url,
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
        )

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from {url}")
            self.errorState = True
            return None

        if res['content'] is None:
            self.error(f"Received no content from {url}")
            self.errorState = True
            return None

        self.sf.cachePut(cacheName, res['content'])

        return self.parseBlacklist(res['content'])

    def parseBlacklist(self, blacklist):
        """Parse a botvrij.eu IOC list

        Args:
            blacklist (str): botvrij.eu ioclist.<type> file

        Returns:
            set: lower-case listed values (host names or IP addresses)
        """
        values = set()

        if not blacklist:
            return values

        for line in blacklist.split('\n'):
            line = line.strip()
            if not line:
                continue
            if line.startswith('#'):
                continue
            value = line.split(" #")[0].strip().lower()
            # Note: Validation with sf.validHost() is too slow to use here
            if not value:
                continue
            values.add(value)

        return values

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        if self.errorState:
            return

        self.results[eventData] = True

        if eventName == "INTERNET_NAME":
            lists = self.HOST_LISTS
            malicious_type = "MALICIOUS_INTERNET_NAME"
            blacklist_type = "BLACKLISTED_INTERNET_NAME"
        elif eventName == "AFFILIATE_INTERNET_NAME":
            if not self.opts.get('checkaffiliates', False):
                return
            lists = self.HOST_LISTS
            malicious_type = "MALICIOUS_AFFILIATE_INTERNET_NAME"
            blacklist_type = "BLACKLISTED_AFFILIATE_INTERNET_NAME"
        elif eventName == "CO_HOSTED_SITE":
            if not self.opts.get('checkcohosts', False):
                return
            lists = self.HOST_LISTS
            malicious_type = "MALICIOUS_COHOST"
            blacklist_type = "BLACKLISTED_COHOST"
        elif eventName == "IP_ADDRESS":
            lists = self.IP_LISTS
            malicious_type = "MALICIOUS_IPADDR"
            blacklist_type = "BLACKLISTED_IPADDR"
        elif eventName == "AFFILIATE_IPADDR":
            if not self.opts.get('checkaffiliates', False):
                return
            lists = self.IP_LISTS
            malicious_type = "MALICIOUS_AFFILIATE_IPADDR"
            blacklist_type = "BLACKLISTED_AFFILIATE_IPADDR"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        self.debug(f"Checking maliciousness of {eventData} ({eventName}) with botvrij.eu")

        url = self.queryBlacklist(eventData, lists)

        if not url:
            return

        text = f"botvrij.eu IOC List [{eventData}]\n<SFURL>{url}</SFURL>"

        evt = SpiderFootEvent(malicious_type, text, self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent(blacklist_type, text, self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_botvrij class
