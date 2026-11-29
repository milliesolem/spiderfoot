# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_wikipediaedits
# Purpose:     Identify edits to Wikipedia articles made from a given IP address
#              or username.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     10/09/2017
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import datetime
import json
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_wikipediaedits(SpiderFootPlugin):

    meta = {
        'name': "Wikipedia Edits",
        'summary': "Identify edits to Wikipedia articles made from a given IP address or username.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Secondary Networks"],
        'dataSource': {
            'website': "https://www.wikipedia.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://www.mediawiki.org/wiki/API:Usercontribs",
                "https://www.mediawiki.org/wiki/API:Main_page",
                "https://foundation.wikimedia.org/wiki/Policy:Wikimedia_Foundation_User-Agent_Policy"
            ],
            'favIcon': "https://www.wikipedia.org/static/favicon/wikipedia.ico",
            'logo': "https://www.wikipedia.org/static/apple-touch/wikipedia.png",
            'description': "Wikipedia is a multilingual online encyclopedia created and maintained as an "
            "open collaboration project by a community of volunteer editors, using a wiki-based editing system.",
        }
    }

    opts = {
        "days_limit": "365"
    }

    optdescs = {
        "days_limit": "Maximum age of data to be considered valid (0 = unlimited)."
    }

    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.__dataSource__ = "Wikipedia"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["IP_ADDRESS", "IPV6_ADDRESS", "USERNAME"]

    def producedEvents(self):
        return ["WIKIPEDIA_PAGE_EDIT"]

    def query(self, qry):
        """Return links to the edits made by a user or IP address.

        Uses list=usercontribs, newest first. When days_limit is set, ucend
        stops the listing at that age (feedcontributions' year/month
        parameters mean "that date and earlier", the opposite of what is
        wanted here).
        """
        params = {
            "action": "query",
            "list": "usercontribs",
            "ucuser": qry,
            "uclimit": "500",
            "ucprop": "ids|title|timestamp",
            "format": "json",
            "formatversion": "2",
        }

        try:
            days_limit = int(self.opts['days_limit'])
        except (TypeError, ValueError):
            days_limit = 0

        if days_limit > 0:
            dt = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days_limit)
            params["ucend"] = dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        res = self.sf.fetchUrl(
            f"https://en.wikipedia.org/w/api.php?{urllib.parse.urlencode(params)}",
            timeout=self.opts['_fetchtimeout'],
            useragent="SpiderFoot"
        )

        if res['code'] != "200":
            self.debug(f"Unexpected response code {res['code']} from Wikipedia")
            return None

        if not res['content']:
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing response from Wikipedia: {e}")
            return None

        if not isinstance(data, dict):
            self.debug(f"Unexpected response from Wikipedia for {qry}")
            return None

        if data.get('error'):
            error = data['error']
            self.debug(f"Wikipedia API error for {qry}: {error.get('info') if isinstance(error, dict) else error}")
            return None

        contribs = (data.get('query') or {}).get('usercontribs')
        if not contribs:
            return None

        links = list()
        for contrib in contribs:
            title = contrib.get('title')
            revid = contrib.get('revid')
            if not title or not revid:
                continue
            page = urllib.parse.quote(title.replace(" ", "_"), safe=":/()',!*")
            link = f"https://en.wikipedia.org/w/index.php?title={page}&diff={revid}"
            if link not in links:
                links.append(link)

        return links

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        # MediaWiki treats '|' as a separator between several users.
        if "|" in eventData:
            self.debug(f"Skipping {eventData}, not a valid Wikipedia user name.")
            return

        data = self.query(eventData)

        if not data:
            self.debug(f"No results from Wikipedia for {eventData}")
            return

        for link in data:
            evt = SpiderFootEvent("WIKIPEDIA_PAGE_EDIT", link, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_wikipediaedits class
