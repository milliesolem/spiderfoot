# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_ahmia
# Purpose:     Searches the Tor search engine 'Ahmia' for content related to the
#              target.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     20/06/2017
# Copyright:   (c) Steve Micallef 2017
# Licence:     MIT
# -------------------------------------------------------------------------------

import html
import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_ahmia(SpiderFootPlugin):

    meta = {
        'name': "Ahmia",
        'flags': ["tor"],
        'summary': "Search Tor 'Ahmia' search engine for mentions of the target.",
        'useCases': ["Footprint", "Investigate"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://ahmia.fi/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://ahmia.fi/about/",
                "https://github.com/ahmia/ahmia-site",
                "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/"
            ],
            'favIcon': "https://ahmia.fi/static/images/favicon.ico",
            'logo': "https://ahmia.fi/static/images/ahmiafi_black.png",
            'description': "Ahmia searches hidden services on the Tor network. To access these hidden services,"
            "you need the Tor browser bundle. Abuse material is not allowed on Ahmia. "
            "See our service blacklist and report abuse material if you find it in the index. "
            "It will be removed as soon as possible.\n"
            "Contributors to Ahmia believe that the Tor network is an important and "
            "resilient distributed platform for anonymity and privacy worldwide. "
            "By providing a search engine for what many call the \"deep web\" or \"dark net\", "
            "Ahmia makes hidden services accessible to a wide range of people, not just Tor network early adopters."
        }
    }

    # Default options
    opts = {
        'fetchlinks': True,
        'fullnames': True
    }

    # Option descriptions
    optdescs = {
        'fetchlinks': "Fetch the darknet pages (via TOR, if enabled) to verify they mention your target.",
        'fullnames': "Search for human names?"
    }

    results = None
    searchToken = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.searchToken = None

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["DOMAIN_NAME", "HUMAN_NAME", "EMAILADDR"]

    # What events this module produces
    def producedEvents(self):
        return ["DARKNET_MENTION_URL", "DARKNET_MENTION_CONTENT"]

    def getSearchToken(self):
        """Read the hidden field Ahmia's search form carries.

        Searches without it are redirected back to the front page. Its name
        and value are random and rotate, so they are scraped, not hard coded.

        Returns:
            dict: hidden field name -> value, or None
        """
        res = self.sf.fetchUrl(
            "https://ahmia.fi/",
            useragent=self.opts['_useragent'],
            timeout=15
        )

        if not res or res['code'] != "200" or not res['content']:
            self.error("Unable to fetch the Ahmia front page.")
            return None

        return self.parseSearchToken(res['content'])

    def parseSearchToken(self, content):
        form = re.search(r'<form[^>]*id="searchForm".*?</form>', content, re.IGNORECASE | re.DOTALL)
        if not form:
            return None

        token = dict()
        for field in re.findall(r'<input[^>]*type="hidden"[^>]*>', form.group(0), re.IGNORECASE):
            name = re.search(r'name="([^"]+)"', field)
            value = re.search(r'value="([^"]*)"', field)
            if name and value:
                token[html.unescape(name.group(1))] = html.unescape(value.group(1))

        return token or None

    def search(self, qry):
        """Search Ahmia, fetching a fresh form token when the current one is refused.

        Returns:
            str: the results page, or None
        """
        for attempt in range(2):
            if not self.searchToken:
                self.searchToken = self.getSearchToken()
                if not self.searchToken:
                    self.error("Unable to find the Ahmia search form token.")
                    return None

            params = urllib.parse.urlencode({'q': qry, **self.searchToken})
            res = self.sf.fetchUrl(
                f"https://ahmia.fi/search/?{params}",
                useragent=self.opts['_useragent'],
                timeout=15
            )

            if not res or not res['content']:
                return None

            # A refused token redirects to the front page.
            if "/search/" not in urllib.parse.urlparse(res.get('realurl') or '').path:
                self.debug("Ahmia refused the search form token, fetching a new one.")
                self.searchToken = None
                continue

            if res['code'] != "200":
                self.error(f"Unexpected HTTP {res['code']} from the Ahmia search.")
                return None

            # Every results page carries the current token for the next search.
            self.searchToken = self.parseSearchToken(res['content']) or self.searchToken

            return res['content']

        self.error("Ahmia refused the search, the search form may have changed.")
        return None

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if not self.opts['fullnames'] and eventName == 'HUMAN_NAME':
            self.debug(f"Skipping HUMAN_NAME: {eventData}")
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        content = self.search(eventData)

        if not content:
            self.info(f"No results for {eventData} returned from Ahmia.fi.")
            return

        # We don't bother with pagination as Ahmia seems fairly limited in coverage
        # and displays hundreds of results per page
        links = re.findall("redirect_url=(.[^\"]+)\"", content, re.IGNORECASE | re.DOTALL)

        if not links:
            self.info(f"No results for {eventData} returned from Ahmia.fi.")
            return

        for link in links:
            if self.checkForStop():
                return

            link = html.unescape(link)

            if link in self.results:
                continue

            self.results[link] = True

            self.debug(f"Found a darknet mention: {link}")

            if not self.sf.urlFQDN(link).endswith(".onion"):
                continue

            if not self.opts['fetchlinks']:
                evt = SpiderFootEvent("DARKNET_MENTION_URL", link, self.__name__, event)
                self.notifyListeners(evt)
                continue

            res = self.sf.fetchUrl(
                link,
                timeout=self.opts['_fetchtimeout'],
                useragent=self.opts['_useragent'],
                verify=False
            )

            if not res or res['content'] is None:
                self.debug(f"Ignoring {link} as no data returned")
                continue

            if eventData not in res['content']:
                self.debug(f"Ignoring {link} as no mention of {eventData}")
                continue

            evt = SpiderFootEvent("DARKNET_MENTION_URL", link, self.__name__, event)
            self.notifyListeners(evt)

            index = res['content'].index(eventData)
            startIndex = max(0, index - 120)
            endIndex = index + len(eventData) + 120

            wdata = res['content'][startIndex:endIndex]
            evt = SpiderFootEvent("DARKNET_MENTION_CONTENT", f"...{wdata}...", self.__name__, evt)
            self.notifyListeners(evt)

# End of sfp_ahmia class
