# -------------------------------------------------------------------------------
# Name:         sfp_slideshare
# Purpose:      Query SlideShare for name and location information.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2018-10-15
# Copyright:   (c) bcoles 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import re

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_slideshare(SpiderFootPlugin):

    meta = {
        'name': "SlideShare",
        'summary': "Gather name and location from SlideShare profiles.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Social Media"],
        'dataSource': {
            'website': "https://www.slideshare.net",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://www.slideshare.net/developers/documentation",
                "https://www.slideshare.net/developers",
                "https://www.slideshare.net/developers/resources",
                "https://www.slideshare.net/developers/oembed"
            ],
            'favIcon': "https://public.slidesharecdn.com/favicon.ico?d8e2a4ed15",
            'logo': "https://public.slidesharecdn.com/images/logo/linkedin-ss/SS_Logo_White_Large.png?6d1f7a78a6",
            'description': "SlideShare (owned by Scribd since 2020, formerly LinkedIn SlideShare) is a hosting service "
            "for professional content including presentations, infographics, documents, and videos. "
            "Users can upload files privately or publicly in PowerPoint, Word, PDF, or OpenDocument format.",
        }
    }

    # Default options
    opts = {
    }

    # Option descriptions
    optdescs = {
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["SOCIAL_MEDIA"]

    # What events this module produces
    def producedEvents(self):
        return ["RAW_RIR_DATA", "GEOINFO"]

    # Extract meta property contents from HTML
    def extractMeta(self, meta_property, html):
        return re.findall(r'<meta property="' + re.escape(meta_property) + r'"\s+content="([^"]+)"\s*/?>', html)

    # SlideShare answers non-browser clients with a JavaScript bot challenge page
    def isChallenge(self, html):
        return '<title>Client Challenge' in html or '/_fs-ch-' in html

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Retrieve profile
        try:
            network = eventData.split(": ")[0]
            url = eventData.split(": ")[1].replace("<SFURL>", "").replace("</SFURL>", "")
        except Exception as e:
            self.debug(f"Unable to parse SOCIAL_MEDIA: {eventData} ({e})")
            return

        if network != "SlideShare":
            self.debug(f"Skipping social network profile, {url}, as not a SlideShare profile")
            return

        # sfp_social passes links on with their query string and fragment
        m = re.match(r'^https?://(?:[a-z]{2,3}\.)?slideshare\.net/([a-zA-Z0-9_\-]+)/?(?:[?#].*)?$', url.strip())
        if not m:
            self.debug(f"Skipping {url}, as not a SlideShare profile URL")
            return

        # Only fetch the profile page itself, once
        url = f"https://www.slideshare.net/{m.group(1)}"
        if url.lower() in self.results:
            self.debug(f"Skipping {url}, already checked.")
            return

        self.results[url.lower()] = True

        res = self.sf.fetchUrl(
            url,
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent']
        )

        if res['content'] is None:
            return

        if self.isChallenge(res['content']):
            self.error("SlideShare served a JavaScript client challenge instead of the profile page; "
                       "it cannot be scraped at the moment.")
            self.errorState = True
            return

        if res['code'] != '200':
            self.debug(f"Unexpected HTTP response code {res['code']} for {url}")
            return

        # Check if the profile is valid and extract name
        human_name = self.extractMeta('slideshare:name', res['content'])

        if not human_name:
            self.debug(f"{url} is not a valid SlideShare profile")
            return

        e = SpiderFootEvent("RAW_RIR_DATA", f"Possible full name: {human_name[0]}", self.__name__, event)
        self.notifyListeners(e)

        # Retrieve location (country)
        location = self.extractMeta('slideshare:location', res['content'])

        if not location:
            return

        if len(location[0]) < 3 or len(location[0]) > 100:
            self.debug("Skipping likely invalid location.")
            return

        e = SpiderFootEvent("GEOINFO", location[0], self.__name__, event)
        self.notifyListeners(e)

# End of sfp_slideshare class
