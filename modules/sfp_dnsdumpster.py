# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_dnsdumpster
# Purpose:     SpiderFoot plug-in for subdomain enumeration using
#              dnsdumpster.com
#
# Author:      TheTechromancer
#
# Created:     05/21/2021
# Copyright:   (c) Steve Micallef 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re

from bs4 import BeautifulSoup

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_dnsdumpster(SpiderFootPlugin):

    meta = {
        "name": "DNSDumpster",
        "summary": "Passive subdomain enumeration using HackerTarget's DNSDumpster",
        "useCases": ["Investigate", "Footprint", "Passive"],
        "categories": ["Passive DNS"],
        "dataSource": {
            "website": "https://dnsdumpster.com/",
            "model": "FREE_NOAUTH_LIMITED",
            "references": [
                "https://dnsdumpster.com/about-faq/",
                "https://dnsdumpster.com/developer/"
            ],
            "favIcon": "https://dnsdumpster.com/static/favicon.ico",
            "description": "DNSdumpster.com is a FREE domain research tool that can discover hosts related to a domain. "
            "Free lookups return up to 50 host records per domain.",
        }
    }

    # Default options
    opts = {}

    # Option descriptions
    optdescs = {}

    baseurl = "https://dnsdumpster.com/"

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.debug("Setting up sfp_dnsdumpster")
        self.results = self.tempStorage()
        self.opts.update(userOpts)

    def watchedEvents(self):
        return ["DOMAIN_NAME", "INTERNET_NAME"]

    def producedEvents(self):
        return ["INTERNET_NAME", "INTERNET_NAME_UNRESOLVED"]

    def query(self, domain):
        """Look a domain up through the DNSDumpster web form and return the host names found.

        The site is an HTMX page: the search form posts the field "target"
        to the URL in its hx-post attribute with the headers in its
        hx-headers attribute, and the answer is an HTML fragment of
        result tables whose first column holds the host names.

        Args:
            domain (str): domain to look up

        Returns:
            list: host names, lower case
        """
        res1 = self.sf.fetchUrl(
            self.baseurl,
            timeout=self.opts.get("_fetchtimeout", 30),
            useragent=self.opts.get("_useragent", "Spiderfoot")
        )
        if res1["code"] != "200" or not res1["content"]:
            self.error(f"Bad response code \"{res1['code']}\" from DNSDumpster")
            return []

        posturl, headers = self.parseSearchForm(res1["content"])
        if not posturl:
            self.error("Could not find the search form on DNSDumpster, the page layout may have changed")
            self.errorState = True
            return []

        headers.update({
            "Origin": self.baseurl.rstrip("/"),
            "Referer": self.baseurl,
            "HX-Request": "true",
            "HX-Target": "results",
            "HX-Current-URL": self.baseurl,
        })
        res2 = self.sf.fetchUrl(
            posturl,
            postData={"target": str(domain).lower()},
            headers=headers,
            timeout=self.opts.get("_fetchtimeout", 30),
            useragent=self.opts.get("_useragent", "Spiderfoot")
        )
        if res2["code"] == "429":
            self.error("You are being rate-limited by DNSDumpster")
            self.errorState = True
            return []

        if res2["code"] != "200" or not res2["content"]:
            self.error(f"Bad response code \"{res2['code']}\" from DNSDumpster")
            return []

        return self.parseHosts(res2["content"], domain)

    def parseSearchForm(self, content):
        """Return the post URL and request headers of the DNSDumpster search form.

        Args:
            content (str): HTML of the DNSDumpster home page

        Returns:
            tuple: (absolute post URL or None, headers dict)
        """
        html = BeautifulSoup(str(content), features="lxml")
        form = html.find("form", attrs={"data-form-id": "mainform"}) or html.find("form", attrs={"hx-post": True})
        if not form or not form.get("hx-post"):
            return None, {}

        posturl = form.get("hx-post")
        if posturl.startswith("/"):
            posturl = self.baseurl.rstrip("/") + posturl

        headers = {}
        try:
            hx_headers = json.loads(form.get("hx-headers") or "{}")
            if isinstance(hx_headers, dict):
                headers = {str(k): str(v) for k, v in hx_headers.items()}
        except ValueError:
            self.debug("Unreadable hx-headers on the DNSDumpster search form")

        return posturl, headers

    def parseHosts(self, content, domain):
        """Extract host names under `domain` from a DNSDumpster results fragment.

        Args:
            content (str): HTML fragment returned by the search form
            domain (str): domain that was looked up

        Returns:
            list: host names, lower case, in page order
        """
        html = BeautifulSoup(str(content), features="lxml")
        match_pattern = re.compile(r"^(?:[a-z0-9_-]+\.)+" + re.escape(domain.lower()) + r"$")

        hosts = []
        for row in html.find_all("tr"):
            cell = row.find("td")
            if cell is None:
                continue
            words = cell.get_text(" ", strip=True).lower().split()
            if not words:
                continue
            # MX rows read "<preference> <host>"
            host = words[-1].rstrip(".")
            if host.startswith("*."):
                host = host[2:]
            if match_pattern.match(host) and host not in hosts:
                hosts.append(host)

        return hosts

    def sendEvent(self, source, host):
        if self.sf.resolveHost(host) or self.sf.resolveHost6(host):
            e = SpiderFootEvent("INTERNET_NAME", host, self.__name__, source)
        else:
            e = SpiderFootEvent("INTERNET_NAME_UNRESOLVED", host, self.__name__, source)
        self.notifyListeners(e)

    def handleEvent(self, event):
        query = str(event.data).lower()

        if self.errorState:
            return

        self.debug(f"Received event, {event.eventType}, from {event.module}")

        # skip if we've already processed this event (or its parent domain/subdomain)
        target = self.getTarget()
        eventDataHash = self.sf.hashstring(query)
        if eventDataHash in self.results or \
                (target.matches(query, includeParents=True) and not
                 target.matches(query, includeChildren=False)):
            self.debug(f"Skipping already-processed event, {event.eventType}, from {event.module}")
            return
        self.results[eventDataHash] = True

        for hostname in self.query(query):
            if target.matches(hostname, includeParents=True) and not \
                    target.matches(hostname, includeChildren=False):
                self.sendEvent(event, hostname)
            else:
                self.debug(f"Invalid subdomain: {hostname}")

# End of sfp_dnsdumpster class
