# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_pageinfo
# Purpose:      SpiderFoot plug-in for scanning retrieved content by other
#               modules (such as sfp_spider) and building up information about
#               the page, such as whether it uses Javascript, has forms, and more.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     02/05/2012
# Copyright:   (c) Steve Micallef 2012
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
from urllib.parse import urlparse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

# Indentify pages that use Javascript libs, handle passwords, have forms,
# permit file uploads and more to come.
regexps = dict({
    'URL_JAVASCRIPT': list(['text/javascript', r'<script[\s>]']),
    'URL_FORM': list([r'<form[\s>]', 'method=[PG]', r'<input\s']),
    'URL_PASSWORD': list([r'<input[^<>]*type=[\"\']*password']),
    'URL_UPLOAD': list(['type=[\"\']*file']),
    'URL_JAVA_APPLET': list(['<applet ']),
    'URL_FLASH': list([r'\.swf[ \'\"]'])
})

# src attribute of every <script> tag, non-greedy so that minified pages
# with many tags on one line yield every script, not just the last one.
# The tag body may not contain "<", which keeps the scan linear on content
# full of unterminated "<script" strings.
SCRIPT_SRC_RX = re.compile(r"<script\b[^<>]*?\ssrc\s*=\s*[\'\"]?([^\'\"\s>]+)", re.IGNORECASE)


class sfp_pageinfo(SpiderFootPlugin):

    meta = {
        'name': "Page Information",
        'summary': "Obtain information about web pages (do they take passwords, do they contain forms, etc.)",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Content Analysis"]
    }

    # Default options
    opts = {}
    optdescs = {}

    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.__dataSource__ = "Target Website"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["TARGET_WEB_CONTENT"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["URL_STATIC", "URL_JAVASCRIPT", "URL_FORM", "URL_PASSWORD",
                "URL_UPLOAD", "URL_JAVA_APPLET", "URL_FLASH", "PROVIDER_JAVASCRIPT"]

    # Handle events sent to this module
    def handleEvent(self, event):
        # We are only interested in the raw data from the spidering module
        # because the spidering module will always provide events with the
        # event.sourceEvent.data set to the URL of the source.
        if "sfp_spider" not in event.module:
            self.debug("Ignoring web content from " + event.module)
            return

        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        eventSource = event.actualSource

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if not eventSource:
            self.debug("Web content without a source URL, skipping.")
            return

        # We aren't interested in describing pages that are not hosted on
        # our base domain.
        if not self.getTarget().matches(self.sf.urlFQDN(eventSource)):
            self.debug(f"Not gathering page info for external site {eventSource}")
            return

        try:
            path = urlparse(eventSource).path.lower()
        except ValueError:
            path = eventSource.lower()

        # Ignore javascript and CSS
        if path.endswith(".css"):
            self.debug("Not attempting to match CSS content.")
            return

        if path.endswith((".js", ".mjs")):
            self.debug("Not attempting to match JS content.")
            return

        if eventSource in self.results:
            self.debug("Already checked this page for a page type, skipping.")
            return

        self.results[eventSource] = list()

        # Check the configured regexps to determine the page type
        for regexpGrp in regexps:
            if regexpGrp in self.results[eventSource]:
                continue

            for regex in regexps[regexpGrp]:
                rx = re.compile(regex, re.IGNORECASE)
                matches = re.findall(rx, eventData)
                if len(matches) > 0 and regexpGrp not in self.results[eventSource]:
                    self.info("Matched " + regexpGrp + " in content from " + eventSource)
                    self.results[eventSource] = self.results[eventSource] + [regexpGrp]
                    evt = SpiderFootEvent(regexpGrp, eventSource, self.__name__, event)
                    self.notifyListeners(evt)

        # If no regexps were matched, consider this a static page
        if len(self.results[eventSource]) == 0:
            self.info("Treating " + eventSource + " as URL_STATIC")
            evt = SpiderFootEvent("URL_STATIC", eventSource, self.__name__, event)
            self.notifyListeners(evt)

        # Check for externally referenced Javascript pages
        seen = set()
        for match in SCRIPT_SRC_RX.findall(eventData):
            match = match.replace('&amp;', '&')
            # Protocol-relative URL (//cdn.example.com/lib.js)
            if match.startswith('//'):
                scheme = urlparse(eventSource).scheme or 'https'
                match = f"{scheme}:{match}"
            if '://' not in match:
                continue
            if match in seen:
                continue
            seen.add(match)
            fqdn = self.sf.urlFQDN(match)
            if not fqdn:
                continue
            if self.getTarget().matches(fqdn):
                continue
            self.debug(f"Externally hosted JavaScript found at: {match}")
            evt = SpiderFootEvent("PROVIDER_JAVASCRIPT", match, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_pageinfo class
