# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_cleantalk
# Purpose:     Checks if a netblock, IP address or e-mail address is on
#              CleanTalk.org's spam blacklists using the spam_check API.
#
# Author:      steve@binarypool.com
#
# Created:     05/08/2018
# Copyright:   (c) Steve Micallef, 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_cleantalk(SpiderFootPlugin):

    meta = {
        'name': "CleanTalk Spam List",
        'summary': "Check if a netblock, IP address or e-mail address is on CleanTalk.org's spam blacklists.",
        'flags': ["apikey"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://cleantalk.org",
            'model': "COMMERCIAL_ONLY",
            'references': [
                "https://cleantalk.org/help/api-spam-check",
                "https://cleantalk.org/spam-check-api",
                "https://cleantalk.org/blacklists",
                "https://cleantalk.org/help/introduction",
            ],
            'apiKeyInstructions': [
                "Visit https://cleantalk.org/spam-check-api",
                "Register an account at https://cleantalk.org/register?platform=api",
                "Subscribe to the Spam Check API",
                "The API key is listed in your CleanTalk dashboard at https://cleantalk.org/my",
            ],
            'favIcon': "https://cleantalk.org/favicons/favicon-16x16.png",
            'logo': "https://cleantalk.org/favicons/favicon-16x16.png",
            'description': "CleanTalk is a Cloud-Based spam filtering service that allows you to protect your website from spam. "
            "CleanTalk provides spam protection that invisible to visitors "
            "without using captcha or other methods when visitors have to prove that they are real people.\n"
            "The Spam Check API checks IP addresses and e-mail addresses against the blacklists "
            "CleanTalk builds from the spam activity seen across the websites it protects.",
        }
    }

    opts = {
        'api_key': '',
        'checkaffiliates': True,
        'checknetblocks': True,
        'maxnetblock': 24,
        'checksubnets': True,
        'maxsubnet': 24,
    }

    optdescs = {
        'api_key': "CleanTalk Spam Check API key.",
        'checkaffiliates': "Apply checks to affiliate IP addresses?",
        'checknetblocks': "Report if any malicious IPs are found within owned netblocks?",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'checksubnets': "Check if any malicious IPs are found within the same subnet of the target?",
        'maxsubnet': "If looking up subnets, the maximum subnet size to look up all the IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
    }

    results = None
    errorState = False

    # spam_check accepts up to 1,000 records per POST request.
    batchSize = 1000

    # A large batch can be answered "In progress" while CleanTalk checks it
    # in parts; the next identical call returns the rest. The API allows 100
    # calls per 60 seconds and answers error_no 10 above that.
    progressRetries = 3
    progressDelay = 2
    limitDelay = 60

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            'IP_ADDRESS',
            'IPV6_ADDRESS',
            'AFFILIATE_IPADDR',
            'AFFILIATE_IPV6_ADDRESS',
            'NETBLOCK_OWNER',
            'NETBLOCK_MEMBER',
            'EMAILADDR',
        ]

    def producedEvents(self):
        return [
            "BLACKLISTED_IPADDR",
            "BLACKLISTED_AFFILIATE_IPADDR",
            "BLACKLISTED_SUBNET",
            "BLACKLISTED_NETBLOCK",
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_NETBLOCK",
            "MALICIOUS_SUBNET",
            "MALICIOUS_EMAILADDR",
        ]

    def query(self, records):
        """Check IP and e-mail addresses with the CleanTalk spam_check API.

        "In progress" answers are retried a few times, and the calls limit
        is waited out once, before giving up.

        Args:
            records (list): IP addresses and/or e-mail addresses, at most batchSize

        Returns:
            dict: check results keyed by record
        """
        progress = 0
        limited = False

        while not self.checkForStop():
            status, results = self.parseApiResponse(self.fetch(records))

            if status == 'ok':
                return results

            if status == 'limit':
                if limited:
                    self.error("CleanTalk API calls limit exceeded.")
                    self.errorState = True
                    return None
                limited = True
                self.info(f"CleanTalk API calls limit reached, waiting {self.limitDelay} seconds.")
                time.sleep(self.limitDelay)
                continue

            if status == 'progress':
                if progress >= self.progressRetries:
                    self.info(f"CleanTalk was still checking {len(records)} record(s) after {progress} retries, skipping them.")
                    return None
                progress += 1
                time.sleep(self.progressDelay)
                continue

            return None

        return None

    def fetch(self, records):
        """Send one spam_check request.

        A single record is sent as a GET parameter, several as the
        comma separated 'data' field of a POST request.

        Args:
            records (list): IP addresses and/or e-mail addresses, at most batchSize

        Returns:
            dict: HTTP response
        """
        params = {
            'method_name': 'spam_check',
            'auth_key': self.opts['api_key'],
        }

        if len(records) == 1:
            params['email' if '@' in records[0] else 'ip'] = records[0]
            res = self.sf.fetchUrl(
                f"https://api.cleantalk.org/?{urllib.parse.urlencode(params)}",
                timeout=self.opts['_fetchtimeout'],
                useragent=self.opts['_useragent'],
            )
        else:
            res = self.sf.fetchUrl(
                f"https://api.cleantalk.org/?{urllib.parse.urlencode(params)}",
                timeout=self.opts['_fetchtimeout'],
                useragent=self.opts['_useragent'],
                headers={'Content-Type': 'application/x-www-form-urlencoded'},
                postData=urllib.parse.urlencode({'data': ','.join(records)}),
            )

        return res

    def parseApiResponse(self, res: dict):
        """Parse a spam_check response.

        Args:
            res (dict): HTTP response

        Returns:
            tuple: (status, results). status is 'ok' with the check results
            keyed by record, 'progress' when CleanTalk is still checking the
            records, 'limit' when the calls limit is exceeded, or 'error'.
        """
        if not res:
            self.error("No response from CleanTalk.")
            return 'error', None

        data = None
        if res.get('content'):
            try:
                data = json.loads(res['content'])
            except Exception as e:
                self.debug(f"Error processing JSON response from CleanTalk: {e}")

        # Errors (unknown key, calls limit exceeded, ...) arrive as
        # {"error_message": ..., "error_no": ...}, with HTTP status 200 or 501.
        if isinstance(data, dict) and data.get('error_message'):
            if str(data.get('error_no')) == '10':
                return 'limit', None
            self.error(f"CleanTalk API error {data.get('error_no')}: {data.get('error_message')}")
            self.errorState = True
            return 'error', None

        if res.get('code') != "200":
            self.error(f"Unexpected HTTP response code {res.get('code')} from CleanTalk.")
            # No code at all means the request did not get through; try again with the next event.
            if res.get('code') is not None:
                self.errorState = True
            return 'error', None

        if not isinstance(data, dict):
            self.error("Unexpected or empty response from CleanTalk.")
            return 'error', None

        results = data.get('data')

        # 'In progress': a call with exactly the same records is still being worked on.
        if results == 'In progress':
            return 'progress', None

        if not isinstance(results, dict):
            self.debug(f"CleanTalk returned no results: {results}")
            return 'error', None

        return 'ok', results

    def isListed(self, result):
        """Check whether a spam_check record result is currently blacklisted.

        Args:
            result (dict): result for one record

        Returns:
            bool: blacklisted
        """
        if not isinstance(result, dict):
            return False

        if result.get('error'):
            self.debug(f"CleanTalk could not check record: {result.get('error')}")
            return False

        try:
            return int(result.get('appears') or 0) == 1
        except (TypeError, ValueError):
            return False

    def describe(self, record, result):
        details = list()
        if result.get('frequency'):
            details.append(f"reported by {result.get('frequency')} sites")
        if result.get('updated'):
            details.append(f"last seen {result.get('updated')}")

        text = f"CleanTalk Spam List [{record}]"
        if details:
            text += f" ({', '.join(details)})"

        return f"{text}\n<SFURL>https://cleantalk.org/blacklists/{urllib.parse.quote(record)}</SFURL>"

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {event.module}")

        if self.errorState:
            return

        if not self.opts['api_key']:
            self.error(f"You enabled {self.__class__.__name__} but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName in ['IP_ADDRESS', 'IPV6_ADDRESS']:
            malicious_type = "MALICIOUS_IPADDR"
            blacklist_type = "BLACKLISTED_IPADDR"
        elif eventName in ['AFFILIATE_IPADDR', 'AFFILIATE_IPV6_ADDRESS']:
            if not self.opts.get('checkaffiliates', False):
                return
            malicious_type = "MALICIOUS_AFFILIATE_IPADDR"
            blacklist_type = "BLACKLISTED_AFFILIATE_IPADDR"
        elif eventName == 'NETBLOCK_OWNER':
            if not self.opts.get('checknetblocks', False):
                return
            max_netblock = self.opts['maxnetblock']
            if IPNetwork(eventData).prefixlen < max_netblock:
                self.debug(f"Network size bigger than permitted: {IPNetwork(eventData).prefixlen} > {max_netblock}")
                return
            malicious_type = "MALICIOUS_NETBLOCK"
            blacklist_type = "BLACKLISTED_NETBLOCK"
        elif eventName == 'NETBLOCK_MEMBER':
            if not self.opts.get('checksubnets', False):
                return
            max_subnet = self.opts['maxsubnet']
            if IPNetwork(eventData).prefixlen < max_subnet:
                self.debug(f"Network size bigger than permitted: {IPNetwork(eventData).prefixlen} > {max_subnet}")
                return
            malicious_type = "MALICIOUS_SUBNET"
            blacklist_type = "BLACKLISTED_SUBNET"
        elif eventName == 'EMAILADDR':
            if not SpiderFootHelpers.validEmail(eventData):
                return
            malicious_type = "MALICIOUS_EMAILADDR"
            blacklist_type = None
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        if eventName.startswith('NETBLOCK_'):
            records = [str(ip) for ip in IPNetwork(eventData)]
        else:
            records = [eventData]

        self.debug(f"Checking maliciousness of {eventData} with CleanTalk Spam List")

        for i in range(0, len(records), self.batchSize):
            if self.checkForStop():
                return

            if self.errorState:
                return

            batch = records[i:i + self.batchSize]
            results = self.query(batch)

            for record in batch:
                self.results[record] = True

            if not results:
                continue

            for record in batch:
                result = results.get(record)

                # A single record may come back keyed in another notation
                # (IPv6 case or compression, e-mail case).
                if result is None and len(batch) == 1 and len(results) == 1:
                    result = list(results.values())[0]

                if not self.isListed(result):
                    continue

                self.debug(f"{record} found in CleanTalk Spam List")

                text = self.describe(record, result)

                if blacklist_type:
                    evt = SpiderFootEvent(blacklist_type, text, self.__name__, event)
                    self.notifyListeners(evt)

                evt = SpiderFootEvent(malicious_type, text, self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_cleantalk class
