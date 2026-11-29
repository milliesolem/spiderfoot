# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_skymem
# Purpose:      SpiderFoot plug-in for retrieving up to 100 e-mail addresses
#               belonging to your target from Skymem.
#
# Author:      <bcoles@gmail.com>
#
# Created:     29/09/2018
# Copyright:   (c) bcoles 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_skymem(SpiderFootPlugin):

    meta = {
        'name': "Skymem",
        'summary': "Look up e-mail addresses on Skymem.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://www.skymem.info/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://www.skymem.info/faq"
            ],
            'favIcon': "https://www.skymem.info/favicon.ico",
            'logo': "",
            'description': "Find email addresses of companies and people.",
        }
    }

    results = None
    errorState = False

    # Default options
    opts = {
    }

    # Option descriptions
    optdescs = {
    }

    baseUrl = "https://www.skymem.info"
    maxPages = 20

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['INTERNET_NAME', "DOMAIN_NAME"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["EMAILADDR", "EMAILADDR_GENERIC"]

    def fetch(self, url):
        """Fetch a Skymem page, returning its HTML or None.

        Skymem sits behind Cloudflare; when it answers with a managed
        challenge ("Just a moment...") no automated client gets through, so
        stop querying for the rest of the scan.
        """
        res = self.sf.fetchUrl(url, timeout=self.opts['_fetchtimeout'], useragent=self.opts['_useragent'])

        headers = res.get('headers') or {}
        content = res['content'] or ''
        if headers.get('cf-mitigated') == 'challenge' or (res['code'] in ['403', '503'] and '<title>Just a moment...</title>' in content):
            self.error("Skymem is serving a Cloudflare challenge to automated clients; unable to query it.")
            self.errorState = True
            return None

        if res['code'] != '200' or not content:
            self.debug(f"No results from Skymem for {url} (HTTP {res['code']})")
            return None

        return content

    def emitEmails(self, content, event):
        for email in sorted(SpiderFootHelpers.extractEmailsFromText(content)):
            # Skip unrelated emails
            mailDom = email.lower().split('@')[1]
            if not self.getTarget().matches(mailDom):
                self.debug("Skipped address: " + email)
                continue

            if email in self.results:
                continue

            self.info("Found e-mail address: " + email)
            if email.split("@")[0] in self.opts['_genericusers'].split(","):
                evttype = "EMAILADDR_GENERIC"
            else:
                evttype = "EMAILADDR"
            evt = SpiderFootEvent(evttype, email, self.__name__, event)
            self.notifyListeners(evt)
            self.results[email] = True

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

        # Get e-mail addresses on this domain
        content = self.fetch(f"{self.baseUrl}/srch?q={urllib.parse.quote(eventData)}")

        if content is None:
            return

        # Extract emails from results page
        self.emitEmails(content, event)

        # Loop through the "More emails for <domain>" pages
        domain_ids = re.findall(r'<a href="/domain/([a-z0-9]+)\?p=', content)

        if not domain_ids:
            return

        domain_id = domain_ids[0]

        for page in range(1, self.maxPages + 1):
            if self.checkForStop():
                return

            content = self.fetch(f"{self.baseUrl}/domain/{domain_id}?p={page}")

            if content is None:
                break

            self.emitEmails(content, event)

            # Check if we're on the last page of results
            max_page = 0
            pages = re.findall(r'/domain/' + domain_id + r'\?p=(\d+)', content)
            for p in pages:
                if int(p) >= max_page:
                    max_page = int(p)
            if page >= max_page:
                break

# End of sfp_skymem class
