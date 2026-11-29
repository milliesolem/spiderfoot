# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_vxvault
# Purpose:      Check if a domain or IP address is malicious according to VXVault.net.
#
# Author:       steve@binarypool.com
#
# Created:     14/12/2013
# Copyright:   (c) Steve Micallef, 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

import urllib.parse

from netaddr import IPAddress

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_vxvault(SpiderFootPlugin):

    meta = {
        'name': "VXVault.net",
        'summary': "Check if a domain or IP address is malicious according to VXVault.net.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "http://vxvault.net/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "http://vxvault.net/ViriList.php",
                "http://vxvault.net/URL_List.php"
            ],
            'favIcon': "http://vxvault.net/favicon.ico",
            'logo': "http://vxvault.net/header.png",
            'description': "VX Vault is a long-running public tracker of malware samples and the URLs "
            "they are distributed from. Its URL list publishes the 100 most recently collected "
            "malware download links.",
        }
    }

    # Default options
    opts = {
        'checkaffiliates': True,
        'checkcohosts': True,
        'cacheperiod': 18
    }

    # Option descriptions
    optdescs = {
        'checkaffiliates': "Apply checks to affiliates?",
        'checkcohosts': "Apply checks to sites found to be co-hosted on the target's IP?",
        'cacheperiod': "Hours to cache list data before re-fetching."
    }

    # vxvault.net serves a self-signed certificate over HTTPS, so the list is fetched over HTTP.
    LIST_URL = "http://vxvault.net/URL_List.php"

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

    # What events is this module interested in for input
    def watchedEvents(self):
        return [
            "INTERNET_NAME",
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "AFFILIATE_IPADDR",
            "AFFILIATE_IPV6_ADDRESS",
            "AFFILIATE_INTERNET_NAME",
            "CO_HOSTED_SITE"
        ]

    # What events this module produces
    def producedEvents(self):
        return [
            "MALICIOUS_IPADDR",
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_COHOST"
        ]

    def queryBlacklist(self, target):
        blacklist = self.retrieveBlacklist()

        if not blacklist:
            return False

        if self.normaliseHost(target) in blacklist:
            self.debug(f"Host name {target} found in VXVault.net blacklist.")
            return True

        return False

    def retrieveBlacklist(self):
        # Parsed once per scan.
        if self.blacklist is not None:
            return self.blacklist

        blacklist = self.sf.cacheGet('vxvault', self.opts.get('cacheperiod', 18))

        if blacklist is not None:
            # A cached copy that holds no entries is ignored and downloaded again. One whose
            # entries are all multi-tenant hosts is a real list that flags nothing.
            hosts = self.parseBlacklist(blacklist)
            if hosts or self.ignoredHosts:
                self.blacklist = hosts
                return self.blacklist

        res = self.sf.fetchUrl(
            self.LIST_URL,
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
        )

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from VXVault.net.")
            self.errorState = True
            return None

        if not res['content']:
            self.error("Received no content from VXVault.net")
            self.errorState = True
            return None

        blacklist = self.parseBlacklist(res['content'])

        # An error page served with 200 must not be cached as an empty list.
        if not blacklist and not self.ignoredHosts:
            self.error("No entries found in the VXVault.net list")
            self.errorState = True
            return None

        self.sf.cachePut("vxvault", res['content'])
        self.blacklist = blacklist

        return self.blacklist

    def parseBlacklist(self, blacklist):
        """Parse plaintext blacklist

        Args:
            blacklist (str): plaintext blacklist from VXVault.net

        Returns:
            set: blacklisted IP addresses and host names, without multi-tenant platform hosts
        """
        hosts = set()
        shared = self.ignoredHosts = set()

        if not blacklist:
            return hosts

        # One URL per line (CRLF) between <pre> and </pre>, after a title and a timestamp line.
        for line in blacklist.split('\n'):
            line = line.strip()
            if not line.lower().startswith('http'):
                continue

            # urlsplit drops ports (common in this list), credentials and IPv6 brackets.
            # Note: validation with sf.validHost() is too slow to use here
            try:
                host = urllib.parse.urlsplit(line).hostname
            except ValueError:
                continue
            if not host:
                continue
            if "." not in host and ":" not in host:
                continue
            host = self.normaliseHost(host)
            # Malware served from github.com, a Discord CDN or a file locker is one tenant's
            # upload: it says nothing about the platform's host name.
            if SpiderFootHelpers.isMultiTenantHost(host):
                shared.add(host)
                continue
            hosts.add(host)

        if shared:
            self.debug(f"Ignoring {len(shared)} multi-tenant host(s) in the VXVault.net list: {', '.join(sorted(shared))}")

        return hosts

    @staticmethod
    def normaliseHost(host):
        """Lower-case host names and write IPv6 addresses in compressed form so lookups match."""
        host = host.lower().rstrip('.')
        if ':' not in host:
            return host
        try:
            return str(IPAddress(host))
        except Exception:
            return host

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        if self.errorState:
            return

        self.results[eventData] = True

        if eventName.startswith("AFFILIATE") and not self.opts['checkaffiliates']:
            return

        if eventName == 'CO_HOSTED_SITE' and not self.opts.get('checkcohosts'):
            return

        if eventName in ['IP_ADDRESS', 'IPV6_ADDRESS']:
            evtType = 'MALICIOUS_IPADDR'
        elif eventName in ['AFFILIATE_IPADDR', 'AFFILIATE_IPV6_ADDRESS']:
            evtType = 'MALICIOUS_AFFILIATE_IPADDR'
        elif eventName == "INTERNET_NAME":
            evtType = "MALICIOUS_INTERNET_NAME"
        elif eventName == 'AFFILIATE_INTERNET_NAME':
            evtType = 'MALICIOUS_AFFILIATE_INTERNET_NAME'
        elif eventName == 'CO_HOSTED_SITE':
            evtType = 'MALICIOUS_COHOST'
        else:
            return

        self.debug(f"Checking maliciousness of {eventData} ({eventName}) with VXVault.net")

        if self.queryBlacklist(eventData):
            text = f"VXVault Malicious URL List [{eventData}]\n<SFURL>{self.LIST_URL}</SFURL>"
            evt = SpiderFootEvent(evtType, text, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_vxvault class
