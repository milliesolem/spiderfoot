# -------------------------------------------------------------------------------
# Name:         sfp_openbugbounty
# Purpose:      Query the Open Bug Bounty database to see if our target appears.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     04/10/2015
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import html
import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_openbugbounty(SpiderFootPlugin):

    meta = {
        'name': "Open Bug Bounty",
        'summary': "Check external vulnerability scanning/reporting service openbugbounty.org to see if the target is listed.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Leaks, Dumps and Breaches"],
        'dataSource': {
            'website': "https://www.openbugbounty.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://www.openbugbounty.org/cert/"
            ],
            'favIcon': "https://www.openbugbounty.org/favicon.ico",
            'logo': "https://www.openbugbounty.org/images/design/logo-obbnew.svg",
            'description': "Open Bug Bounty is an open, disintermediated, cost-free, and community-driven bug bounty platform "
            "for coordinated, responsible and ISO 29147 compatible vulnerability disclosure.\n"
            "The role of Open Bug Bounty is limited to independent verification of the "
            "submitted vulnerabilities and proper notification of website owners by all available means. "
            "Once notified, the website owner and the researcher are in direct contact to "
            "remediate the vulnerability and coordinate its disclosure. "
            "At this and at any later stages, we never act as an intermediary between "
            "website owners and security researchers.",
        }
    }
    # Default options
    opts = {
    }

    # Option descriptions
    optdescs = {
    }

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["INTERNET_NAME"]

    # What events this module produces
    def producedEvents(self):
        return ["VULNERABILITY_DISCLOSURE"]

    @staticmethod
    def isChallenge(res):
        """Check whether a response is a Cloudflare bot challenge rather than content.

        Args:
            res (dict): fetchUrl response

        Returns:
            bool
        """
        headers = res.get('headers') or {}
        if headers.get('cf-mitigated') == 'challenge':
            return True

        content = str(res.get('content') or '')
        return res.get('code') in ['403', '429', '503'] and (
            '<title>Just a moment...</title>' in content or 'challenges.cloudflare.com' in content
        )

    # Query openbugbounty.org
    def queryOBB(self, qry):
        ret = list()
        base = "https://www.openbugbounty.org"
        url = base + "/search/?" + urllib.parse.urlencode({'search': qry})
        res = self.sf.fetchUrl(url, timeout=30, useragent=self.opts['_useragent'])

        if not res or res['content'] is None:
            self.debug("No content returned from openbugbounty.org")
            return None

        if self.isChallenge(res):
            self.error("openbugbounty.org answered with a Cloudflare bot challenge; it cannot be queried from this network.")
            self.errorState = True
            return None

        if res['code'] != '200':
            self.debug(f"Unexpected HTTP response code {res['code']} from openbugbounty.org")
            return None

        rx = re.compile(r'<div class=.cell1.>\s*<a href=["\']([^"\']+)["\'][^>]*>([^<]+)</a>', re.IGNORECASE)
        for path, host in rx.findall(str(res['content'])):
            host = html.unescape(host).strip().lower()

            # Report only the host itself and its sub-domains
            if host != qry.lower() and not host.endswith("." + qry.lower()):
                continue

            entry = "From openbugbounty.org: <SFURL>" + urllib.parse.urljoin(base, html.unescape(path)) + "</SFURL>"
            if entry not in ret:
                ret.append(entry)

        return ret

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        data = list()

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        obb = self.queryOBB(eventData)
        if obb:
            data.extend(obb)

        for n in data:
            # Notify other modules of what you've found
            e = SpiderFootEvent("VULNERABILITY_DISCLOSURE", n, self.__name__, event)
            self.notifyListeners(e)

# End of sfp_openbugbounty class
