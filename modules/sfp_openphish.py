# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_openphish
# Purpose:      Check if a host/domain is malicious according to OpenPhish.com.
#
# Author:       steve@binarypool.com
#
# Created:     28/06/2018
# Copyright:   (c) Steve Micallef, 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_openphish(SpiderFootPlugin):

    meta = {
        'name': "OpenPhish",
        'summary': "Check if a host/domain is malicious according to OpenPhish.com.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://openphish.com/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://openphish.com/phishing_feeds.html",
                "https://openphish.com/terms.html",
                "https://github.com/openphish/public_feed"
            ],
            'favIcon': "",
            'logo': "https://openphish.com/static/openphish_logo2.png",
            'description': "Timely. Accurate. Relevant Threat Intelligence.\n"
            "OpenPhish is a fully automated self-contained platform for phishing intelligence. "
            "It identifies phishing sites and performs intelligence analysis in real time "
            "without human intervention and without using any external resources, such as blacklists. "
            "The free Community Feed of phishing URLs is published on GitHub and refreshed every 12 hours.",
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

    # https://openphish.com/feed.txt now redirects here; the feeds page links it directly.
    FEED_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"

    results = None
    errorState = False
    blacklist = None
    # Multi-tenant hosts the last parseBlacklist() call dropped.
    ignoredHosts = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.blacklist = None

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "INTERNET_NAME",
            "AFFILIATE_INTERNET_NAME",
            "CO_HOSTED_SITE",
        ]

    def producedEvents(self):
        return [
            "BLACKLISTED_INTERNET_NAME",
            "BLACKLISTED_AFFILIATE_INTERNET_NAME",
            "BLACKLISTED_COHOST",
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_COHOST",
        ]

    def queryBlacklist(self, target):
        blacklist = self.retrieveBlacklist()

        if not blacklist:
            return False

        if target.lower().rstrip('.') in blacklist:
            self.debug(f"Host name {target} found in OpenPhish blacklist.")
            return True

        return False

    def retrieveBlacklist(self):
        # Parsed once per scan.
        if self.blacklist is not None:
            return self.blacklist

        blacklist = self.sf.cacheGet('openphish', self.opts.get('cacheperiod', 18))

        if blacklist is not None:
            # A cached copy that holds no entries is ignored and downloaded again. One whose
            # entries are all multi-tenant hosts is a real list that flags nothing.
            hosts = self.parseBlacklist(blacklist)
            if hosts or self.ignoredHosts:
                self.blacklist = hosts
                return self.blacklist

        res = self.sf.fetchUrl(
            self.FEED_URL,
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
        )

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from OpenPhish.")
            self.errorState = True
            return None

        if not res['content']:
            self.error("Received no content from OpenPhish")
            self.errorState = True
            return None

        blacklist = self.parseBlacklist(res['content'])

        # An error page served with 200 must not be cached as an empty list.
        if not blacklist and not self.ignoredHosts:
            self.error("No entries found in the OpenPhish list")
            self.errorState = True
            return None

        self.sf.cachePut("openphish", res['content'])
        self.blacklist = blacklist

        return self.blacklist

    def parseBlacklist(self, blacklist):
        """Parse plaintext blacklist

        Args:
            blacklist (str): plaintext blacklist from OpenPhish

        Returns:
            set: blacklisted host names, without multi-tenant platform hosts
        """
        hosts = set()
        shared = self.ignoredHosts = set()

        if not blacklist:
            return hosts

        for line in blacklist.split('\n'):
            line = line.strip()
            if not line.lower().startswith('http'):
                continue

            # urlsplit drops ports, credentials and IPv6 brackets and lower-cases the host.
            # Note: validation with sf.validHost() is too slow to use here
            try:
                host = urllib.parse.urlsplit(line).hostname
            except ValueError:
                continue
            if not host:
                continue
            host = host.rstrip('.')
            if "." not in host:
                continue
            # A phishing page on docs.google.com, github.com or bit.ly is one tenant's
            # content: it says nothing about the platform's host name.
            if SpiderFootHelpers.isMultiTenantHost(host):
                shared.add(host)
                continue
            hosts.add(host)

        if shared:
            self.debug(f"Ignoring {len(shared)} multi-tenant host(s) in the OpenPhish list: {', '.join(sorted(shared))}")

        return hosts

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
            malicious_type = "MALICIOUS_INTERNET_NAME"
            blacklist_type = "BLACKLISTED_INTERNET_NAME"
        elif eventName == "AFFILIATE_INTERNET_NAME":
            if not self.opts.get('checkaffiliates', False):
                return
            malicious_type = "MALICIOUS_AFFILIATE_INTERNET_NAME"
            blacklist_type = "BLACKLISTED_AFFILIATE_INTERNET_NAME"
        elif eventName == "CO_HOSTED_SITE":
            if not self.opts.get('checkcohosts', False):
                return
            malicious_type = "MALICIOUS_COHOST"
            blacklist_type = "BLACKLISTED_COHOST"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        self.debug(f"Checking maliciousness of {eventData} ({eventName}) with OpenPhish")

        if not self.queryBlacklist(eventData):
            return

        text = f"OpenPhish [{eventData}]\n<SFURL>{self.FEED_URL}</SFURL>"

        evt = SpiderFootEvent(malicious_type, text, self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent(blacklist_type, text, self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_openphish class
