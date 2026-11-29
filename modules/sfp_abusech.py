# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_abusech
# Purpose:     Check if a host/domain, IP address or netblock is malicious according
#              to Abuse.ch.
#
# Author:       steve@binarypool.com
#
# Created:     14/12/2013
# Copyright:   (c) Steve Micallef, 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

import csv
import urllib.parse

from netaddr import IPAddress, IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_abusech(SpiderFootPlugin):

    meta = {
        'name': "abuse.ch",
        'summary': "Check if a host/domain, IP address or netblock is malicious according to Abuse.ch.",
        'flags': ["apikey-optional"],
        'useCases': ["Passive", "Investigate"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://www.abuse.ch",
            'model': "FREE_AUTH_UNLIMITED",
            'references': [
                "https://feodotracker.abuse.ch/blocklist/",
                "https://urlhaus.abuse.ch/api/",
                "https://abusech-docs.spamhaus.com/api-reference",
            ],
            'apiKeyInstructions': [
                "Visit https://auth.abuse.ch/",
                "Log in with X, Google, LinkedIn, GitHub or an e-mail sign-in link",
                "On your profile page, generate a new key in the API Keys section; this is your Auth-Key",
                "The Auth-Key is required for the URLhaus check only; Feodo Tracker is queried without one",
            ],
            'favIcon': "https://abuse.ch/favicon.ico",
            'logo': "https://abuse.ch/images/abusech.svg",
            'description': "abuse.ch is a non-profit project, operated together with Spamhaus, "
            "running a couple of projects helping internet service providers and "
            "network operators protecting their infrastructure from malware.\n"
            "IT-Security researchers, vendors and law enforcement agencies rely on data from abuse.ch, "
            "trying to make the internet a safer place.",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'abusefeodoip': True,
        'abuseurlhaus': True,
        'checkaffiliates': True,
        'checkcohosts': True,
        'cacheperiod': 18,
        'checknetblocks': True,
        'checksubnets': True
    }

    # Option descriptions
    optdescs = {
        'api_key': "abuse.ch Auth-Key, needed for the URLhaus check (free, from https://auth.abuse.ch/).",
        'abusefeodoip': "Enable abuse.ch Feodo Tracker IP check?",
        'abuseurlhaus': "Enable abuse.ch URLhaus check? Requires an abuse.ch Auth-Key.",
        'checkaffiliates': "Apply checks to affiliates?",
        'checkcohosts': "Apply checks to sites found to be co-hosted on the target's IP?",
        'cacheperiod': "Hours to cache list data before re-fetching.",
        'checknetblocks': "Report if any malicious IPs are found within owned netblocks?",
        'checksubnets': "Check if any malicious IPs are found within the same subnet of the target?"
    }

    FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
    URLHAUS_EXPORT_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"

    results = None
    errorState = False
    failedLists = None
    ignoredHosts = None
    urlhausHosts = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.failedLists = set()
        self.ignoredHosts = set()
        self.urlhausHosts = None

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return [
            "INTERNET_NAME",
            "IP_ADDRESS",
            "NETBLOCK_MEMBER",
            "AFFILIATE_INTERNET_NAME",
            "AFFILIATE_IPADDR",
            "CO_HOSTED_SITE",
            "NETBLOCK_OWNER"
        ]

    # What events this module produces
    def producedEvents(self):
        return [
            "MALICIOUS_IPADDR",
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_SUBNET",
            "MALICIOUS_COHOST",
            "MALICIOUS_NETBLOCK"
        ]

    def enabledLists(self):
        lists = set()
        if self.opts.get('abusefeodoip'):
            lists.add('feodo')
        if self.opts.get('abuseurlhaus') and self.opts.get('api_key'):
            lists.add('urlhaus')
        return lists

    def listFailed(self, name):
        """Stop using one list; give up entirely once every enabled list has failed."""
        self.failedLists.add(name)
        if self.enabledLists() <= self.failedLists:
            self.errorState = True

    def queryFeodoTrackerBlacklist(self, target, targetType):
        blacklist = self.retrieveFeodoTrackerBlacklist()

        if not blacklist:
            return False

        if targetType == "ip":
            if target in blacklist:
                self.debug(f"IP address {target} found in Abuse.ch Feodo Tracker.")
                return True
        elif targetType == "netblock":
            netblock = IPNetwork(target)
            for ip in blacklist:
                if IPAddress(ip) in netblock:
                    self.debug(f"IP address {ip} found within netblock/subnet {target} in Abuse.ch Feodo Tracker.")
                    return True

        return False

    def retrieveFeodoTrackerBlacklist(self):
        if 'feodo' in self.failedLists:
            return None

        blacklist = self.sf.cacheGet('abusech_feodo', self.opts.get('cacheperiod', 18))

        if blacklist is not None:
            return self.parseFeodoTrackerBlacklist(blacklist)

        res = self.sf.fetchUrl(
            self.FEODO_URL,
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
        )

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from Abuse.ch Feodo Tracker.")
            self.listFailed('feodo')
            return None

        if res['content'] is None:
            self.error("Received no content from Abuse.ch Feodo Tracker")
            self.listFailed('feodo')
            return None

        self.sf.cachePut("abusech_feodo", res['content'])

        return self.parseFeodoTrackerBlacklist(res['content'])

    def parseFeodoTrackerBlacklist(self, blacklist):
        """Parse plaintext blacklist

        Args:
            blacklist (str): plaintext blacklist from Abuse.ch Feodo Tracker

        Returns:
            set: blacklisted IP addresses
        """
        ips = set()

        if not blacklist:
            return ips

        for ip in blacklist.split('\n'):
            ip = ip.strip()
            if not ip:
                continue
            if ip.startswith('#'):
                continue
            if not self.sf.validIP(ip):
                continue
            ips.add(ip)

        return ips

    def queryUrlHausBlacklist(self, target, targetType):
        blacklist = self.retrieveUrlHausBlacklist()

        if not blacklist:
            return False

        if targetType == "ip":
            if target in blacklist:
                self.debug(f"IP address {target} found in Abuse.ch URLhaus.")
                return True
        elif targetType == "domain":
            if target.lower() in blacklist:
                self.debug(f"Host name {target} found in Abuse.ch URLhaus.")
                return True

        return False

    def retrieveUrlHausBlacklist(self):
        if not self.opts.get('api_key'):
            if 'urlhaus' not in self.failedLists:
                self.info("No abuse.ch Auth-Key set, skipping the URLhaus check.")
                self.failedLists.add('urlhaus')
            return None

        if 'urlhaus' in self.failedLists:
            return None

        # Parsed once per scan rather than once per event.
        if self.urlhausHosts is not None:
            return self.urlhausHosts

        blacklist = self.sf.cacheGet('abusech_urlhaus_recent', self.opts.get('cacheperiod', 18))

        if blacklist is not None:
            self.urlhausHosts = self.parseUrlHausBlacklist(blacklist)
            return self.urlhausHosts

        # The Auth-Key is a path segment of the export URL (the community API
        # does not take it as a header or query parameter), so keep the URL
        # out of our own log lines and ask fetchUrl not to log the request.
        res = self.sf.fetchUrl(
            self.URLHAUS_EXPORT_URL.format(key=urllib.parse.quote(self.opts['api_key'], safe='')),
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
            noLog=True,
        )

        if res['code'] in ["401", "403"]:
            self.error("abuse.ch rejected the Auth-Key for the URLhaus export.")
            self.listFailed('urlhaus')
            return None

        if res['code'] == "429":
            self.error("Daily download limit reached for the URLhaus export.")
            self.listFailed('urlhaus')
            return None

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from Abuse.ch URLhaus.")
            self.listFailed('urlhaus')
            return None

        if res['content'] is None:
            self.error("Received no content from Abuse.ch URLhaus")
            self.listFailed('urlhaus')
            return None

        content = res['content']
        # fetchUrl hands back bytes when the body is not valid UTF-8.
        if isinstance(content, bytes):
            content = content.decode('utf-8', errors='replace')

        self.sf.cachePut("abusech_urlhaus_recent", content)

        self.urlhausHosts = self.parseUrlHausBlacklist(content)
        return self.urlhausHosts

    def parseUrlHausBlacklist(self, blacklist):
        """Parse the URLhaus recent.csv export

        Rows look like "id","dateadded","url","url_status",... with '#' comment
        lines; the first http(s) field of a row that is not a link back to
        URLhaus itself is taken as the malware URL. Multi-tenant hosts
        (github.com, cdn.discordapp.com, bit.ly, ...) are left out: malware
        uploaded there is one tenant's file and says nothing about the host.
        They are kept in self.ignoredHosts.

        Args:
            blacklist (str): CSV export from Abuse.ch URLhaus

        Returns:
            set: lower-case host names and IP addresses serving malware URLs
        """
        hosts = set()
        shared = self.ignoredHosts = set()

        if not blacklist:
            return hosts

        lines = [line for line in blacklist.splitlines() if line.strip() and not line.startswith('#')]

        for row in csv.reader(lines):
            for field in row:
                field = field.strip()
                if not field.lower().startswith(('http://', 'https://')):
                    continue
                try:
                    host = urllib.parse.urlsplit(field).hostname
                except ValueError:
                    break
                if not host or host == 'urlhaus.abuse.ch':
                    continue
                if host in shared or SpiderFootHelpers.isMultiTenantHost(host):
                    shared.add(host)
                elif "." in host or ":" in host:
                    hosts.add(host)
                break

        if shared:
            self.debug(f"Ignoring {len(shared)} multi-tenant host(s) in the URLhaus export: {', '.join(sorted(shared))}")

        return hosts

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

        if eventName == 'IP_ADDRESS':
            targetType = 'ip'
            evtType = 'MALICIOUS_IPADDR'
        elif eventName == 'AFFILIATE_IPADDR':
            if not self.opts.get('checkaffiliates', False):
                return
            targetType = 'ip'
            evtType = 'MALICIOUS_AFFILIATE_IPADDR'
        elif eventName == 'NETBLOCK_OWNER':
            if not self.opts.get('checknetblocks', False):
                return
            targetType = 'netblock'
            evtType = 'MALICIOUS_NETBLOCK'
        elif eventName == 'NETBLOCK_MEMBER':
            if not self.opts.get('checksubnets', False):
                return
            targetType = 'netblock'
            evtType = 'MALICIOUS_SUBNET'
        elif eventName == "INTERNET_NAME":
            targetType = 'domain'
            evtType = "MALICIOUS_INTERNET_NAME"
        elif eventName == 'AFFILIATE_INTERNET_NAME':
            if not self.opts.get('checkaffiliates', False):
                return
            targetType = 'domain'
            evtType = 'MALICIOUS_AFFILIATE_INTERNET_NAME'
        elif eventName == 'CO_HOSTED_SITE':
            if not self.opts.get('checkcohosts', False):
                return
            targetType = 'domain'
            evtType = 'MALICIOUS_COHOST'
        else:
            return

        if targetType in ['ip', 'netblock'] and self.opts.get('abusefeodoip', False):
            self.debug(f"Checking maliciousness of {eventData} ({eventName}) with Abuse.ch Feodo Tracker")
            if self.queryFeodoTrackerBlacklist(eventData, targetType):
                text = f"Abuse.ch Feodo Tracker [{eventData}]\n<SFURL>{self.FEODO_URL}</SFURL>"
                evt = SpiderFootEvent(evtType, text, self.__name__, event)
                self.notifyListeners(evt)

        if targetType in ['ip', 'domain'] and self.opts.get('abuseurlhaus', False):
            self.debug(f"Checking maliciousness of {eventData} ({eventName}) with Abuse.ch URLhaus")
            if self.queryUrlHausBlacklist(eventData, targetType):
                url = f"https://urlhaus.abuse.ch/host/{eventData.lower()}/"
                text = f"Abuse.ch URL Haus Blacklist [{eventData}]\n<SFURL>{url}</SFURL>"
                evt = SpiderFootEvent(evtType, text, self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_abusech class
