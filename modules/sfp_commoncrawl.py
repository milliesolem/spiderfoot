# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_commoncrawl
# Purpose:      Searches the commoncrawl.org project's indexes for URLs related
#               to the target.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     05/09/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_commoncrawl(SpiderFootPlugin):

    meta = {
        'name': "CommonCrawl",
        'summary': "Searches for URLs found through CommonCrawl.org.",
        'flags': [],
        'useCases': ["Footprint", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://commoncrawl.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://index.commoncrawl.org/",
                "https://commoncrawl.org/get-started",
                "https://github.com/webrecorder/pywb/wiki/CDX-Server-API#api-reference"
            ],
            'favIcon': "https://commoncrawl.org/wp-content/themes/commoncrawl/img/favicon.png",
            'logo': "https://commoncrawl.org/wp-content/themes/commoncrawl/img/favicon.png",
            'description': "We build and maintain an open repository of web crawl data that can be accessed and analyzed by anyone.\n"
            "Everyone should have the opportunity to indulge their curiosities, analyze the world and pursue brilliant ideas. "
            "Small startups or even individuals can now access high quality crawl data that was previously "
            "only available to large search engine corporations.",
        }
    }

    # Default options
    opts = {
        "indexes": 6
    }

    # Option descriptions
    optdescs = {
        "indexes": "Number of most recent indexes to attempt, because results tend to be occasionally patchy."
    }

    results = None
    indexBase = list()
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.indexBase = list()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def search(self, target):
        ret = list()
        for index in self.indexBase:
            if self.checkForStop():
                break

            params = urllib.parse.urlencode({
                'url': f"{target}/*",
                'output': 'json'
            }, safe='/*')
            url = f"https://index.commoncrawl.org/{index}-index?{params}"
            res = self.sf.fetchUrl(url, timeout=60,
                                   useragent=self.opts['_useragent'])

            # pywb answers 404 {"message": "No Captures found for: ..."} when
            # the index holds nothing for the host; that is not an outage.
            if res['code'] == "404":
                self.debug(f"No captures for {target} in {index}")
                continue

            if res['code'] in ["429", "503"]:
                self.error("You are being rate-limited by CommonCrawl.")
                self.errorState = True
                return None

            if res['code'] in ["401", "402", "403"]:
                self.error("CommonCrawl search doesn't seem to be available.")
                self.errorState = True
                return None

            # The index server also answers 400 when it fails to read its own
            # index files ("Error: ('Connection aborted.', ConnectionResetError(...))"),
            # and 502 when overloaded. Both are transient and only affect this index.
            if res['code'] != "200" or not res['content']:
                self.error(f"Unable to query CommonCrawl index {index} (HTTP {res['code']}).")
                continue

            ret.append(res['content'])

        return ret

    def getLatestIndexes(self):
        # The index page is populated by JavaScript from this list, newest first.
        url = "https://index.commoncrawl.org/collinfo.json"
        res = self.sf.fetchUrl(url, timeout=60,
                               useragent=self.opts['_useragent'])

        if res['code'] in ["400", "401", "402", "403", "404"]:
            self.error("CommonCrawl index collection doesn't seem to be available.")
            self.errorState = True
            return list()

        if not res['content']:
            self.error("CommonCrawl index collection doesn't seem to be available.")
            self.errorState = True
            return list()

        try:
            collections = json.loads(res['content'])
        except Exception as e:
            self.error(f"Malformed index collection list from CommonCrawl: {e}")
            self.errorState = True
            return list()

        if not isinstance(collections, list):
            collections = list()

        indexes = set()
        for collection in collections:
            if not isinstance(collection, dict):
                continue
            # Monthly crawls are named CC-MAIN-<year>-<week>
            m = re.match(r"^CC-MAIN-(\d{4})-(\d{2})$", str(collection.get('id', '')))
            if m:
                indexes.add((int(m.group(1)), int(m.group(2))))

        topindexes = sorted(indexes, reverse=True)[0:int(self.opts['indexes'])]

        if len(topindexes) < int(self.opts['indexes']):
            self.error("Not able to find latest CommonCrawl indexes.")
            self.errorState = True
            return list()

        retindex = [f"CC-MAIN-{year}-{week:02d}" for year, week in topindexes]
        self.debug("CommonCrawl indexes: " + str(retindex))
        return retindex

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["INTERNET_NAME"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["LINKED_URL_INTERNAL"]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        if len(self.indexBase) == 0:
            self.indexBase = self.getLatestIndexes()

        if not self.indexBase:
            self.error("Unable to fetch CommonCrawl index.")
            return

        if len(self.indexBase) == 0:
            self.error("Unable to fetch CommonCrawl index.")
            return

        data = self.search(eventData)
        if not data:
            self.debug(f"No CommonCrawl captures found for {eventData}")
            return

        sent = list()
        for content in data:
            for line in content.split("\n"):
                if self.checkForStop():
                    return

                if len(line) < 2:
                    continue

                try:
                    link = json.loads(line)
                except Exception as e:
                    self.debug(f"Malformed JSON line from CommonCrawl.org: {e}")
                    continue

                if not isinstance(link, dict) or not link.get('url'):
                    continue

                # CommonCrawl sometimes returns hosts with a trailing . after the domain
                link['url'] = link['url'].replace(eventData + ".", eventData)

                if link['url'] in sent:
                    continue
                sent.append(link['url'])

                evt = SpiderFootEvent("LINKED_URL_INTERNAL", link['url'],
                                      self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_commoncrawl class
