# -------------------------------------------------------------------------------
# Name:         sfp_h1.nobbd.de
# Purpose:      Query the the unofficial HackerOne disclosure timeline database
#               to see if our target appears.
#
# Author:      Dhiraj Mishra <dhiraj@notsosecure.com>
# Created:     28/10/2018
# Copyright:   (c) Dhiraj Mishra
# Licence:     MIT
# -------------------------------------------------------------------------------

import ast
import html
import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_h1nobbdde(SpiderFootPlugin):

    meta = {
        'name': "HackerOne (Unofficial)",
        'summary': "Check external vulnerability scanning/reporting service h1.nobbd.de to see if the target is listed.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Leaks, Dumps and Breaches"],
        'dataSource': {
            'website': "http://www.nobbd.de/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "http://h1.nobbd.de/",
                "http://www.nobbd.de/index.php#projekte"
            ],
            'favIcon': "http://www.nobbd.de/favicon.ico",
            'logo': "http://www.nobbd.de/favicon.ico",
            'description': "Unofficial Bug Monitoring platform for HackerOne.",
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

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["DOMAIN_NAME"]

    # What events this module produces
    def producedEvents(self):
        return ["VULNERABILITY_DISCLOSURE"]

    @staticmethod
    def cleanTitle(title):
        """Decode a report title as h1.nobbd.de serves it.

        Titles are HTML-escaped and, for reports imported in recent years,
        wrapped in a Python bytes literal: title="b&#039;XSS on x.example.com&#039; ".

        Args:
            title (str): raw title attribute

        Returns:
            str: report title
        """
        title = html.unescape(title or '').strip()
        m = re.match(r"^b(['\"])(.*)\1$", title, re.DOTALL)
        if not m:
            return title

        # Decode the literal so escapes such as \' and UTF-8 \xNN bytes come
        # out as text; literal_eval only ever builds constants.
        try:
            value = ast.literal_eval(title)
        except (ValueError, SyntaxError):
            value = None

        if isinstance(value, bytes):
            return value.decode('utf-8', errors='replace').strip()

        return m.group(2).strip()

    # Query h1.nobbd.de
    def queryOBB(self, qry):
        ret = list()
        # The site does not offer HTTPS (TLS handshake failure).
        url = "http://h1.nobbd.de/search.php?" + urllib.parse.urlencode({'q': qry})
        res = self.sf.fetchUrl(url, timeout=30, useragent=self.opts['_useragent'])

        if not res or res['content'] is None:
            self.debug("No content returned from h1.nobbd.de")
            return None

        if res['code'] != '200':
            self.debug(f"Unexpected HTTP response code {res['code']} from h1.nobbd.de")
            return None

        # The name must not be part of a longer host label (notexample.com)
        name_rx = re.compile(r"(?<![a-z0-9\-])" + re.escape(qry.lower()) + r"(?![a-z0-9\-])")
        rx = re.compile(r'<a class="title" href="([^"]+)"[^>]*?title="([^"]*)"', re.IGNORECASE)

        for link, title in rx.findall(str(res['content'])):
            title = self.cleanTitle(title)
            link = html.unescape(link).strip()

            if not title or not link.startswith('http'):
                continue

            if not name_rx.search(title.lower()):
                continue

            entry = title + "\n<SFURL>" + link + "</SFURL>"
            if entry not in ret:
                ret.append(entry)

        return ret

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        data = list()

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        obb = self.queryOBB(eventData)
        if obb:
            data.extend(obb)

        for n in data:
            e = SpiderFootEvent("VULNERABILITY_DISCLOSURE", n, self.__name__, event)
            self.notifyListeners(e)

# End of sfp_h1nobbdde class
