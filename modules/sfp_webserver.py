# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_webserver
# Purpose:      SpiderFoot plug-in for scanning retrieved content by other
#               modules (such as sfp_spider) and identifying web servers used
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     06/04/2012
# Copyright:   (c) Steve Micallef 2012
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
from urllib.parse import urljoin, urlparse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_webserver(SpiderFootPlugin):

    meta = {
        'name': "Web Server Identifier",
        'summary': "Obtain web server banners to identify versions of web servers being used.",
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
        return ["WEBSERVER_HTTPHEADERS"]

    # What events this module produces
    def producedEvents(self):
        return ["WEBSERVER_BANNER", "WEBSERVER_TECHNOLOGY",
                'LINKED_URL_INTERNAL', 'LINKED_URL_EXTERNAL']

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        eventSource = event.actualSource

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if not eventSource:
            self.debug("HTTP headers without a source URL, skipping.")
            return

        if eventSource in self.results:
            return

        self.results[eventSource] = True

        if not self.getTarget().matches(self.sf.urlFQDN(eventSource)):
            self.debug("Not collecting web server information for external sites.")
            return

        try:
            jdata = json.loads(eventData)
            if jdata is None:
                return
        except Exception:
            self.error("Received HTTP headers from another module in an unexpected format.")
            return

        if not isinstance(jdata, dict):
            self.error("Received HTTP headers from another module in an unexpected format.")
            return

        jdata = {str(k).lower(): str(v) for k, v in jdata.items() if v is not None}

        links = list()

        # Check location header for linked URLs (relative redirects included)
        location = jdata.get('location', '').strip()
        if location:
            links.append(urljoin(eventSource, location))

        # Check CSP headers for linked URLs. Wildcard sources such as
        # https://*.example.com are patterns, not URLs, and are skipped.
        for csp_header in ['content-security-policy', 'content-security-policy-report-only']:
            for directive in jdata.get(csp_header, '').split(';'):
                for string in directive.split():
                    if '*' in string:
                        continue
                    links.append(string)

        seen = set()
        for link in links:
            if not (link.startswith('http://') or link.startswith('https://')):
                continue
            if link in seen:
                continue
            seen.add(link)
            fqdn = self.sf.urlFQDN(link)
            if not fqdn:
                continue
            if self.getTarget().matches(fqdn):
                evt = SpiderFootEvent('LINKED_URL_INTERNAL', link, self.__name__, event)
            else:
                evt = SpiderFootEvent('LINKED_URL_EXTERNAL', link, self.__name__, event)
            self.notifyListeners(evt)

        # Could apply some smarts here, for instance looking for certain
        # banners and therefore classifying them further (type and version,
        # possibly OS. This could also trigger additional tests, such as 404s
        # and other errors to see what the header looks like.
        server = jdata.get('server')
        if server:
            self.info(f"Found web server: {server} ({eventSource})")
            evt = SpiderFootEvent("WEBSERVER_BANNER", server, self.__name__, event)
            self.notifyListeners(evt)

        cookies = jdata.get('set-cookie')

        tech = list()

        powered_by = jdata.get('x-powered-by')
        if powered_by:
            tech.append(powered_by)

        generator = jdata.get('x-generator')
        if generator:
            tech.append(generator)

        if 'x-aspnet-version' in jdata or 'x-aspnetmvc-version' in jdata:
            tech.append("ASP.NET")

        if 'x-drupal-cache' in jdata or 'x-drupal-dynamic-cache' in jdata:
            tech.append("Drupal")

        if cookies and 'PHPSESS' in cookies:
            tech.append("PHP")

        if cookies and 'JSESSIONID' in cookies:
            tech.append("Java/JSP")

        if cookies and 'ASP.NET' in cookies:
            tech.append("ASP.NET")

        if cookies and '.AspNetCore.' in cookies:
            tech.append("ASP.NET Core")

        if cookies and 'laravel_session' in cookies:
            tech.append("Laravel")

        # File extension of the page itself, not anywhere in the URL
        # (www.php.net or www.asp.net are not PHP or ASP pages).
        try:
            path = urlparse(eventSource).path.lower()
        except ValueError:
            path = ''

        if '.asp' in path:
            tech.append("ASP")

        if '.jsp' in path:
            tech.append("Java/JSP")

        if '.php' in path:
            tech.append("PHP")

        for t in sorted(set(tech)):
            evt = SpiderFootEvent("WEBSERVER_TECHNOLOGY", t, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_webserver class
