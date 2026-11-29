# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_isc
# Purpose:      Check if an IP address is malicious according to SANS ISC.
#
# Author:       steve@binarypool.com
#
# Created:     14/12/2013
# Copyright:   (c) Steve Micallef, 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_isc(SpiderFootPlugin):

    meta = {
        'name': "Internet Storm Center",
        'summary': "Check if an IP address is malicious according to SANS ISC.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://isc.sans.edu",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://isc.sans.edu/api/",
                "https://isc.sans.edu/howto.html",
                "https://isc.sans.edu/honeypot.html",
                "https://isc.sans.edu/glossary.html",
                "https://isc.sans.edu/fightback.html"
            ],
            'favIcon': "https://isc.sans.edu/iscfavicon.ico",
            'logo': "https://isc.sans.edu/images/logos/isc/large.png",
            'description': "The ISC provides a free analysis and warning service to thousands of Internet users "
            "and organizations, and is actively working with Internet Service Providers to "
            "fight back against the most malicious attackers.\n"
            "Thousands of sensors that work with most firewalls, intrusion detection systems, "
            "home broadband devices, and nearly all operating systems are constantly collecting information about "
            "unwanted traffic arriving from the Internet. "
            "These devices feed the DShield database where human volunteers as well as machines pour through "
            "the data looking for abnormal trends and behavior. "
            "The resulting analysis is posted to the ISC's main web page where it can be automatically retrieved "
            "by simple scripts or can be viewed in near real time by any Internet user.",
        }
    }

    opts = {
        'checkaffiliates': True
    }

    optdescs = {
        'checkaffiliates': "Apply checks to affiliates?"
    }

    # ISC redirects "default" user agents, including SpiderFoot's stock
    # Firefox 62 string, to https://isc.sans.edu/properbots.html and asks bots
    # to identify themselves, so this module always sends its own.
    USER_AGENT = "SpiderFoot (sfp_isc; +https://github.com/smicallef/spiderfoot)"

    # properbots.html: "limit yourself to 1 request per second".
    MIN_INTERVAL = 1.0

    results = None
    errorState = False
    lastRequest = 0.0

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.lastRequest = 0.0

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # The ISC IP API only knows IPv4. An IPv6 address is answered with a
    # placeholder record (number: false) carrying site-wide totals, so IPv6
    # events are not watched.
    def watchedEvents(self):
        return [
            "IP_ADDRESS",
            "AFFILIATE_IPADDR",
        ]

    def producedEvents(self):
        return [
            "BLACKLISTED_IPADDR",
            "BLACKLISTED_AFFILIATE_IPADDR",
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
        ]

    def query(self, ip):
        """Fetch the ISC summary for an IPv4 address.

        Args:
            ip (str): IPv4 address

        Returns:
            dict: the "ip" object of the JSON reply, or None
        """
        if not ip:
            return None

        wait = self.lastRequest + self.MIN_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)

        res = self.sf.fetchUrl(
            f"https://isc.sans.edu/api/ip/{ip}?json",
            timeout=self.opts['_fetchtimeout'],
            useragent=self.USER_AGENT,
        )

        self.lastRequest = time.monotonic()

        if 'properbots' in str(res.get('realurl') or ''):
            self.error("ISC refused the request's User-Agent (redirected to https://isc.sans.edu/properbots.html).")
            self.errorState = True
            return None

        if res['code'] == "429":
            self.error("You are being rate-limited by ISC; the API asks clients to back off.")
            self.errorState = True
            return None

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from ISC.")
            self.errorState = True
            return None

        if not res['content']:
            self.error("Received no content from ISC")
            self.errorState = True
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from ISC: {e}")
            return None

        if not isinstance(data, dict):
            self.debug(f"Unexpected response from ISC for {ip}")
            return None

        if data.get('error'):
            self.debug(f"ISC could not look up {ip}: {data.get('error')}")
            return None

        info = data.get('ip')

        if not isinstance(info, dict):
            self.debug(f"No information found from ISC for {ip}")
            return None

        # Anything but the queried address is a placeholder or an error record.
        if info.get('number') != ip:
            self.debug(f"ISC returned a record for {info.get('number')!r} instead of {ip}, skipping")
            return None

        return info

    @staticmethod
    def reportCount(value):
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0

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

        if eventName == 'IP_ADDRESS':
            malicious_type = 'MALICIOUS_IPADDR'
            blacklist_type = 'BLACKLISTED_IPADDR'
        elif eventName == 'AFFILIATE_IPADDR':
            if not self.opts.get('checkaffiliates', False):
                return
            malicious_type = 'MALICIOUS_AFFILIATE_IPADDR'
            blacklist_type = 'BLACKLISTED_AFFILIATE_IPADDR'
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        data = self.query(eventData)

        if not data:
            return

        # count: reports (packets) from this address; attacks: distinct targets.
        attacks = self.reportCount(data.get('attacks'))
        count = self.reportCount(data.get('count'))

        if not attacks and not count:
            self.debug(f"No attack reports for {eventData} at ISC")
            return

        url = f"https://isc.sans.edu/ipinfo/{eventData}"
        text = f"Internet Storm Center [{eventData}]\n<SFURL>{url}</SFURL>"

        evt = SpiderFootEvent(malicious_type, text, self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent(blacklist_type, text, self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_isc class
