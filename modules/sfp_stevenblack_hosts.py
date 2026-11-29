# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_stevenblackhosts
# Purpose:     Check if a domain is malicious (malware or adware) according to
#              Steven Black Hosts block list.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2021-08-30
# Copyright:   (c) bcoles 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_stevenblack_hosts(SpiderFootPlugin):

    meta = {
        'name': "Steven Black Hosts",
        'summary': "Check if a domain is malicious (malware or adware) according to Steven Black Hosts list.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://github.com/StevenBlack/hosts",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
                "https://github.com/StevenBlack/hosts/blob/master/readme.md",
            ],
            'description': "Consolidating and extending hosts files (for malware and adware) "
            "from several well-curated sources."
        }
    }

    opts = {
        'checkaffiliates': True,
        'checkcohosts': True,
        'cacheperiod': 24
    }

    optdescs = {
        'checkaffiliates': "Apply checks to affiliates?",
        'checkcohosts': "Apply checks to sites found to be co-hosted on the target's IP?",
        'cacheperiod': "Hours to cache list data before re-fetching."
    }

    results = None
    errorState = False
    blocklist = None

    url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.blocklist = None

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "INTERNET_NAME",
            "AFFILIATE_INTERNET_NAME",
            "CO_HOSTED_SITE"
        ]

    def producedEvents(self):
        return [
            "BLACKLISTED_INTERNET_NAME",
            "BLACKLISTED_AFFILIATE_INTERNET_NAME",
            "BLACKLISTED_COHOST",
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_COHOST"
        ]

    def queryBlocklist(self, target):
        blocklist = self.retrieveBlocklist()

        if not blocklist:
            return False

        if target.lower() in blocklist:
            self.debug(f"Host name {target} found in Steven Black Hosts block list.")
            return True

        return False

    def retrieveBlocklist(self):
        if self.blocklist is not None:
            return self.blocklist

        blocklist = self.sf.cacheGet('stevenblack_hosts', self.opts.get('cacheperiod', 24))

        if blocklist is not None:
            self.blocklist = self.parseBlocklist(blocklist)
            return self.blocklist

        res = self.sf.fetchUrl(
            self.url,
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
        )

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from {self.url}")
            self.errorState = True
            return None

        if res['content'] is None:
            self.error(f"Received no content from {self.url}")
            self.errorState = True
            return None

        blocklist = self.parseBlocklist(res['content'])

        # An error page served with HTTP 200 parses to nothing; do not cache it.
        if not blocklist:
            self.error(f"No blocked hosts found in {self.url}")
            self.errorState = True
            return None

        self.sf.cachePut("stevenblack_hosts", res['content'])

        self.blocklist = blocklist
        return self.blocklist

    def parseBlocklist(self, blocklist):
        """Parse plaintext block list

        Blocked hosts are "0.0.0.0 host" lines, optionally followed by a
        "# comment". The file also starts with localhost entries for other
        addresses, and has indented comment lines and blank lines.

        Args:
            blocklist (str): plaintext Steven Black Hosts block list

        Returns:
            set: blocked host names
        """
        hosts = set()

        if not blocklist:
            return hosts

        for line in blocklist.split('\n'):
            line = line.split('#', 1)[0].strip()
            if not line:
                continue

            fields = line.split()
            if len(fields) < 2:
                continue

            if fields[0] != '0.0.0.0':
                continue

            # Note: Validation with sf.validHost() is too slow to use here
            for host in fields[1:]:
                host = host.lower().rstrip('.')
                if not host or host == '0.0.0.0':
                    continue
                hosts.add(host)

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

        self.debug(f"Checking maliciousness of {eventData} ({eventName}) with Steven Black Hosts blocklist")

        if not self.queryBlocklist(eventData):
            return

        text = f"Steven Black Hosts Blocklist [{eventData}]\n<SFURL>{self.url}</SFURL>"

        evt = SpiderFootEvent(malicious_type, text, self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent(blacklist_type, text, self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_stevenblack_hosts class
