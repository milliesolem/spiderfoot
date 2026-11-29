# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_email
# Purpose:      SpiderFoot plug-in for scanning retrieved content by other
#               modules (such as sfp_spider) and identifying e-mail addresses
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     06/04/2012
# Copyright:   (c) Steve Micallef 2012
# Licence:     MIT
# -------------------------------------------------------------------------------

import html
import re

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin

# Modules whose RAW_RIR_DATA is a public profile looked up only because its
# name equals a USERNAME. Such a profile is often someone else's who shares the
# name, so an address in it would be attributed to the target and searched by
# other modules (those modules hold back namesakes' details for the same reason,
# see their username_details option). Their RAW_RIR_DATA is not searched.
NAMESAKE_SOURCES = frozenset([
    "sfp_forumaccounts", "sfp_gamingprofiles", "sfp_telegram", "sfp_tool_userscanner", "sfp_youtube",
])


class sfp_email(SpiderFootPlugin):

    meta = {
        'name': "E-Mail Address Extractor",
        'summary': "Identify e-mail addresses in any obtained data.",
        'useCases': ["Passive", "Investigate", "Footprint"],
        'categories': ["Content Analysis"]
    }

    opts = {
    }

    optdescs = {
    }

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc

        for opt in userOpts.keys():
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["TARGET_WEB_CONTENT", "BASE64_DATA", "AFFILIATE_DOMAIN_WHOIS",
                "CO_HOSTED_SITE_DOMAIN_WHOIS", "DOMAIN_WHOIS", "NETBLOCK_WHOIS",
                "LEAKSITE_CONTENT", "RAW_DNS_RECORDS", "RAW_FILE_META_DATA",
                'RAW_RIR_DATA', "SIMILARDOMAIN_WHOIS",
                "SSL_CERTIFICATE_RAW", "SSL_CERTIFICATE_ISSUED", "TCP_PORT_OPEN_BANNER",
                "WEBSERVER_BANNER", "WEBSERVER_HTTPHEADERS"]

    # What events this module produces
    def producedEvents(self):
        return ["EMAILADDR", "EMAILADDR_GENERIC", "AFFILIATE_EMAILADDR"]

    @staticmethod
    def unescape(data: str) -> str:
        """Undo the escaping that hides e-mail addresses in web content.

        JSON embedded in pages escapes characters as \\u003c (<), \\u003e (>)
        and \\u0040 (@), which would otherwise end up in the local part
        ("u003cinfo@example.com"); HTML entities are also used to obfuscate
        addresses ("info&#64;example.com").

        Args:
            data (str): content

        Returns:
            str: content with escapes decoded
        """
        if not isinstance(data, str):
            return data

        if '\\u00' in data:
            data = re.sub(r"\\u00([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), data)

        if '&' in data:
            data = html.unescape(data)

        return data

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventName == "RAW_RIR_DATA" and srcModuleName in NAMESAKE_SOURCES:
            self.debug(f"Ignoring RAW_RIR_DATA from {srcModuleName}: profiles found by name may be someone else's.")
            return

        emails = SpiderFootHelpers.extractEmailsFromText(self.unescape(eventData))
        for email in sorted(set(email.lower() for email in emails)):
            evttype = "EMAILADDR"

            # Get the domain and strip potential ending .
            mailDom = email.split('@')[1].strip('.')
            if not self.sf.validHost(mailDom, self.opts['_internettlds']):
                self.debug(f"Skipping {email} as not a valid e-mail.")
                continue

            if not self.getTarget().matches(mailDom, includeChildren=True, includeParents=True) and not self.getTarget().matches(email):
                self.debug("External domain, so possible affiliate e-mail")
                evttype = "AFFILIATE_EMAILADDR"

            if eventName.startswith("AFFILIATE_"):
                evttype = "AFFILIATE_EMAILADDR"

            if not evttype.startswith("AFFILIATE_") and email.split("@")[0] in self.opts['_genericusers'].split(","):
                evttype = "EMAILADDR_GENERIC"

            self.info(f"Found e-mail address: {email}")
            mail = email.strip('.')

            evt = SpiderFootEvent(evttype, mail, self.__name__, event)
            if event.moduleDataSource:
                evt.moduleDataSource = event.moduleDataSource
            else:
                evt.moduleDataSource = "Unknown"
            self.notifyListeners(evt)

# End of sfp_email class
