# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_crossref
# Purpose:      SpiderFoot plug-in for scanning links identified from the
#               spidering process, and for external links, fetching them to
#               see if those sites link back to the original site, indicating a
#               potential relationship between the external sites.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     06/04/2012
# Copyright:   (c) Steve Micallef 2012
# Licence:     MIT
# -------------------------------------------------------------------------------

import re

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_crossref(SpiderFootPlugin):

    meta = {
        'name': "Cross-Referencer",
        'summary': "Identify whether other domains are associated ('Affiliates') of the target by looking for links back to the target site(s).",
        'flags': [],
        'useCases': ["Footprint"],
        'categories': ["Crawling and Scanning"]
    }

    opts = {
        'checkbase': True
    }

    optdescs = {
        "checkbase": "Check the base URL of the potential affiliate if no direct affiliation found?"
    }

    # URL -> affiliate host name it established, or '' when it did not link back
    fetched = None
    # (input event type, affiliate host name) pairs already reported
    reported = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.fetched = self.tempStorage()
        self.reported = set()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            'LINKED_URL_EXTERNAL',
            'SIMILARDOMAIN',
            'CO_HOSTED_SITE',
            'DARKNET_MENTION_URL'
        ]

    def producedEvents(self):
        return [
            'AFFILIATE_INTERNET_NAME',
            'AFFILIATE_WEB_CONTENT'
        ]

    def fetch(self, url):
        res = self.sf.fetchUrl(
            url,
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
            sizeLimit=10000000,
            verify=False
        )

        if not res or res['content'] is None:
            self.debug(f"Ignoring {url} as no data returned")
            return None

        return res

    def linksToTarget(self, content):
        """Check whether content mentions one of the target's names as a link or host.

        Args:
            content (str): page content

        Returns:
            bool: a target name is present, delimited the way it appears in URLs
        """
        for name in self.getTarget().getNames():
            if not name:
                continue

            # Search for mentions of our host/domain in the external site's data
            pat = re.compile(
                r"[\.\'\/\"\ ]" + re.escape(name) + r"[\.\'\/\"\ ]",
                re.IGNORECASE
            )

            if pat.search(str(content)):
                return True

        return False

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # SIMILARDOMAIN and CO_HOSTED_SITE events are domains, not URLs.
        # Assume HTTP.
        if eventName in ['SIMILARDOMAIN', 'CO_HOSTED_SITE']:
            url = 'http://' + eventData.lower()
        elif 'URL' in eventName:
            url = eventData
        else:
            return

        fqdn = self.sf.urlFQDN(url)

        if not fqdn:
            self.debug(f"Ignoring {url} as it has no host name")
            return

        # We are only interested in external sites for the crossref
        if self.getTarget().matches(fqdn):
            self.debug(f"Ignoring {url} as not external")
            return

        if url in self.fetched:
            # Tested already, maybe for an event of another type: a domain
            # can arrive as CO_HOSTED_SITE and later as SIMILARDOMAIN. Re-use
            # the verdict, and give each input type its own affiliate event,
            # since correlations/strong_similardomain_crossref.yaml looks for
            # one whose source is the SIMILARDOMAIN.
            affiliate = self.fetched[url]
            if affiliate and (eventName, affiliate) not in self.reported:
                self.reportAffiliate(event, affiliate)
            else:
                self.debug(f"Ignoring {url} as already tested")
            return

        self.fetched[url] = ''

        if not self.sf.resolveHost(fqdn) and not self.sf.resolveHost6(fqdn):
            self.debug(f"Ignoring {url} as {fqdn} does not resolve")
            return

        self.debug(f"Testing URL for affiliation: {url}")

        res = self.fetch(url)

        matched = bool(res) and self.linksToTarget(res['content'])

        # If the name wasn't found in the affiliate, and checkbase is set,
        # fetch the base URL of the affiliate to check for a crossref.
        page = url
        if not matched and eventName == "LINKED_URL_EXTERNAL" and self.opts['checkbase']:
            url = SpiderFootHelpers.urlBaseUrl(page)

            if not url:
                return

            if url in self.fetched:
                # The base URL was tested for an earlier page on this site
                affiliate = self.fetched[url]
                self.fetched[page] = affiliate
                if affiliate and (eventName, affiliate) not in self.reported:
                    self.reportAffiliate(event, affiliate)
                return

            self.fetched[url] = ''

            res = self.fetch(url)
            matched = bool(res) and self.linksToTarget(res['content'])

        if not matched:
            return

        affiliate = self.sf.urlFQDN(url)
        self.fetched[url] = affiliate
        self.fetched[page] = affiliate

        self.info(f"Found link to target from affiliate: {url}")

        evt1 = self.reportAffiliate(event, affiliate)

        evt2 = SpiderFootEvent(
            "AFFILIATE_WEB_CONTENT",
            res['content'],
            self.__name__,
            evt1
        )
        evt2.moduleDataSource = evt1.moduleDataSource
        self.notifyListeners(evt2)

    def reportAffiliate(self, event, affiliate):
        """Emit the affiliate host name found for an input event.

        Args:
            event (SpiderFootEvent): input event
            affiliate (str): host name of the site that links back

        Returns:
            SpiderFootEvent: the AFFILIATE_INTERNET_NAME event
        """
        if not event.moduleDataSource:
            event.moduleDataSource = "Unknown"

        self.reported.add((event.eventType, affiliate))

        evt = SpiderFootEvent(
            "AFFILIATE_INTERNET_NAME",
            affiliate,
            self.__name__,
            event
        )
        evt.moduleDataSource = event.moduleDataSource
        self.notifyListeners(evt)
        return evt

# End of sfp_crossref class
