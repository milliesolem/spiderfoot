# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_wikileaks
# Purpose:      Searches Wikileaks for mentions of domain names and e-mails.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     16/11/2016
# Copyright:   (c) Steve Micallef 2016
# Licence:     MIT
# -------------------------------------------------------------------------------

import datetime
import html
import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_wikileaks(SpiderFootPlugin):

    meta = {
        'name': "Wikileaks",
        'summary': "Search Wikileaks for mentions of domain names and e-mail addresses.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Leaks, Dumps and Breaches"],
        'dataSource': {
            'website': "https://wikileaks.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://wikileaks.org/-Leaks-.html#submit",
                "https://wikileaks.org/What-is-WikiLeaks.html"
            ],
            'favIcon': "https://wikileaks.org/IMG/favicon.ico",
            'logo': "https://wikileaks.org/IMG/favicon.ico",
            'description': "WikiLeaks specializes in the analysis and publication of large datasets of censored "
            "or otherwise restricted official materials involving war, spying and corruption. "
            "It has so far published more than 10 million documents and associated analyses.",
        }
    }

    # Default options
    opts = {
        'daysback': 0,
        'external': True,
        'max_pages': 10
    }

    # Option descriptions
    optdescs = {
        'daysback': "How many days back to consider a leak valid for capturing. 0 = unlimited.",
        'external': "Include external leak sources such as Associated Twitter accounts, Snowden + Hammond Documents, Cryptome Documents, ICWatch, This Day in WikiLeaks Blog and WikiLeaks Press, WL Central.",
        'max_pages': "Maximum number of result pages (20 results each) to fetch per search term."
    }

    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["DOMAIN_NAME", "EMAILADDR", "HUMAN_NAME"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["LEAKSITE_CONTENT", "LEAKSITE_URL"]

    @staticmethod
    def cleanText(text):
        return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", text))).strip()

    def parseResults(self, content):
        """Parse one search.wikileaks.org results page.

        Returns ([(url, title, leak, excerpt)], has_next_page).
        """
        results = list()

        for block in content.split('<div class="result">')[1:]:
            link = re.search(r'<h4>\s*<a href="([^"]+)"[^>]*>(.*?)</a>\s*</h4>', block, re.S)
            if not link:
                continue

            url = html.unescape(link.group(1)).strip()
            if not url.lower().startswith(("http://", "https://")):
                continue

            excerpt = re.search(r'<div class="excerpt">(.*?)</div>', block, re.S)
            leak = re.search(r'<div class="leak-label">\s*<div>(.*?)</div>', block, re.S)

            results.append((
                url,
                self.cleanText(link.group(2)),
                self.cleanText(leak.group(1)) if leak else "",
                self.cleanText(excerpt.group(1)) if excerpt else ""
            ))

        # The "next" pager item loses its link (class="next disabled") on the last page.
        has_next = re.search(r'<li class="next"><a href="', content) is not None

        return results, has_next

    def query(self, qry, page):
        params = {
            'query': f'"{qry}"',
            'released_date_start': self.maxDate(),
            'include_external_sources': "True" if self.opts['external'] else "",
            'new_search': "True",
            'order_by': "most_relevant",
        }

        if page > 1:
            params['page'] = str(page)

        res = self.sf.fetchUrl(
            "https://search.wikileaks.org/?" + urllib.parse.urlencode(params),
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent']
        )

        if res['code'] != "200" or not res['content']:
            self.error(f"Unable to fetch Wikileaks content (HTTP {res['code']}).")
            return None

        return res['content']

    def maxDate(self):
        try:
            daysback = int(self.opts['daysback'] or 0)
        except (TypeError, ValueError):
            daysback = 0

        if daysback <= 0:
            return ""

        newDate = datetime.datetime.now() - datetime.timedelta(days=daysback)
        return newDate.strftime("%Y-%m-%d")

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data
        self.currentEventSrc = event

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        page = 1
        while page <= int(self.opts['max_pages']):
            if self.checkForStop():
                return

            content = self.query(eventData, page)
            if not content:
                return

            results, has_next = self.parseResults(content)

            for url, title, leak, excerpt in results:
                if url in self.results:
                    continue

                self.results[url] = True

                self.debug(f"Found a link: {url}")

                evt = SpiderFootEvent("LEAKSITE_URL", url, self.__name__, event)
                self.notifyListeners(evt)

                if excerpt:
                    text = "\n".join(x for x in [title, leak, excerpt] if x)
                    evt2 = SpiderFootEvent("LEAKSITE_CONTENT", text, self.__name__, evt)
                    self.notifyListeners(evt2)

            if not results or not has_next:
                return

            page += 1

# End of sfp_wikileaks class
