# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_phishtank
# Purpose:      Check if a host/domain is malicious according to PhishTank.
#
# Author:       steve@binarypool.com
#
# Created:     14/12/2013
# Copyright:   (c) Steve Micallef, 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

import csv
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_phishtank(SpiderFootPlugin):

    meta = {
        'name': "PhishTank",
        'summary': "Check if a host/domain is malicious according to PhishTank.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://phishtank.com/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://phishtank.com/developer_info.php",
                "https://phishtank.com/faq.php"
            ],
            'favIcon': "https://www.google.com/s2/favicons?domain=https://phishtank.com/",
            'logo': "https://phishtank.com/images/logo_with_tagline.gif",
            'description': "PhishTank, operated by Cisco Talos, is a community clearing house for phishing URLs: "
            "submit suspected phishes, track the status of your submissions and verify other users' submissions. "
            "The database of verified, online phishes is published hourly.",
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

    # Redirects to a signed CDN URL. Without an application key only a few
    # downloads a day are allowed, which the cache keeps us well within.
    FEED_URL = "https://data.phishtank.com/data/online-valid.csv"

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
            return None

        phish_id = blacklist.get(target.lower().rstrip('.'))

        if phish_id:
            self.debug(f"Host name {target} found in phishtank.com blacklist.")

        return phish_id

    def retrieveBlacklist(self):
        # The dump is ~8 MB and 40k rows; parse it once per scan, not once per event.
        if self.blacklist is not None:
            return self.blacklist

        blacklist = self.sf.cacheGet('phishtank', self.opts.get('cacheperiod', 18))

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
            useragent="SpiderFoot",
        )

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from phishtank.com.")
            self.errorState = True
            return None

        if not res['content']:
            self.error("Received no content from phishtank.com")
            self.errorState = True
            return None

        blacklist = self.parseBlacklist(res['content'])

        if not blacklist and not self.ignoredHosts:
            self.error("No phishing entries found in the phishtank.com download")
            self.errorState = True
            return None

        self.sf.cachePut("phishtank", res['content'])
        self.blacklist = blacklist

        return self.blacklist

    def parseBlacklist(self, blacklist):
        """Parse plaintext blacklist

        Args:
            blacklist (str): plaintext blacklist from phishtank.com

        Returns:
            dict: blacklisted host name -> PhishTank ID of its most recent phish,
            without multi-tenant platform hosts
        """
        hosts = dict()
        shared = self.ignoredHosts = set()

        if not blacklist:
            return hosts

        # Columns: phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target
        # URLs containing commas are quoted, so the rows need a real CSV parser.
        for row in csv.reader(blacklist.splitlines()):
            if len(row) < 2:
                continue
            phish_id = row[0].strip()
            if not phish_id.isdigit():
                continue
            # urlsplit drops ports, credentials and IPv6 brackets and lower-cases the host.
            # Note: validation with sf.validHost() is too slow to use here
            try:
                host = urllib.parse.urlsplit(row[1].strip()).hostname
            except ValueError:
                continue
            if not host:
                continue
            host = host.rstrip('.')
            if "." not in host:
                continue
            # A phish on docs.google.com, bit.ly or qrco.de is one tenant's content: it says
            # nothing about the platform's host name (these hosts recur thousands of times).
            if host in shared or SpiderFootHelpers.isMultiTenantHost(host):
                shared.add(host)
                continue
            # Mostly newest first, but not strictly; keep the newest phish per host.
            if int(phish_id) > int(hosts.get(host, 0)):
                hosts[host] = phish_id

        if shared:
            self.debug(f"Ignoring {len(shared)} multi-tenant host(s) in the PhishTank list: {', '.join(sorted(shared))}")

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

        self.debug(f"Checking maliciousness of {eventData} ({eventName}) with phishtank.com")

        phish_id = self.queryBlacklist(eventData)

        if not phish_id:
            return

        url = f"https://www.phishtank.com/phish_detail.php?phish_id={phish_id}"
        text = f"PhishTank [{eventData}]\n<SFURL>{url}</SFURL>"

        evt = SpiderFootEvent(malicious_type, text, self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent(blacklist_type, text, self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_phishtank class
