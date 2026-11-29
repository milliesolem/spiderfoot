# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_company
# Purpose:      SpiderFoot plug-in for scanning retrieved content by other
#               modules (such as sfp_spider) and identifying company names.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     09/09/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

# The start of the next attribute in a certificate subject: "CN=", " OU=",
# or a dotted OID such as "2.5.4.5=".
CERT_ATTRIBUTE_RE = re.compile(r"\s*[A-Za-z0-9][A-Za-z0-9.-]*=")


class sfp_company(SpiderFootPlugin):

    meta = {
        'name': "Company Name Extractor",
        'summary': "Identify company names in any obtained data.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Content Analysis"]
    }

    opts = {
        'filterjscss': True
    }

    optdescs = {
        'filterjscss': "Filter out company names that originated from CSS/JS content. Enabling this avoids detection of popular Javascript and web framework author company names."
    }

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    @staticmethod
    def certificateOrganization(subject: str) -> str:
        """Extract the organisation from a certificate subject.

        Subjects arrive in several forms: RFC 4514 from sflib.parseCert
        ("CN=www.paypal.com,O=PayPal\\, Inc.,L=San Jose,ST=California,C=US"),
        the "<Name(C=US,O=PayPal\\, Inc.,CN=...)>" repr older versions stored, the OpenSSL
        one-line form sfp_circllu passes on, where commas inside a value
        are not escaped ("C=US, O=GitHub, Inc., CN=github.com"), and the
        slash form ("/C=US/O=Example Inc/CN=example.com"). The value runs
        up to the next "TYPE=" attribute (a name or a dotted OID) or the end.

        Args:
            subject (str): certificate subject

        Returns:
            str: organisation name, with RFC 4514 escapes removed
        """
        m = re.search(r"(?:^|[,(/+\s])O=", subject)
        if not m:
            return None

        value = subject[m.end():].rstrip()
        # str() of a cryptography Name object wraps the RDNs in "<Name(...)>"
        if value.endswith(")>"):
            value = value[:-2]

        org = ""
        i = 0
        while i < len(value):
            c = value[i]
            if c == "\\" and i + 1 < len(value):
                # RFC 4514 escape, such as "\,"
                org += value[i + 1]
                i += 2
                continue
            if c in ",/+" and CERT_ATTRIBUTE_RE.match(value, i + 1):
                break
            org += c
            i += 1

        return org.strip() or None

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["TARGET_WEB_CONTENT", "SSL_CERTIFICATE_ISSUED",
                "DOMAIN_WHOIS", "NETBLOCK_WHOIS",
                "AFFILIATE_DOMAIN_WHOIS", "AFFILIATE_WEB_CONTENT"]

    # What events this module produces
    def producedEvents(self):
        return ["COMPANY_NAME", "AFFILIATE_COMPANY_NAME"]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        # Various ways to identify companies in text
        # Support up to three word company names with each starting with
        # a capital letter, allowing for hyphens brackets and numbers within.
        pattern_prefix = r"(?=[,;:\'\">\(= ]|^)\s?([A-Z0-9\(\)][A-Za-z0-9\-&,\.][^ \"\';:><]*)?\s?([A-Z0-9\(\)][A-Za-z0-9\-&,\.]?[^ \"\';:><]*|[Aa]nd)?\s?([A-Z0-9\(\)][A-Za-z0-9\-&,\.]?[^ \"\';:><]*)?\s+"
        pattern_match_re = [
            'LLC', r'L\.L\.C\.?', 'AG', r'A\.G\.?', 'GmbH', r'Pty\.?\s+Ltd\.?',
            r'Ltd\.?', r'Pte\.?', r'Inc\.?', r'INC\.?', 'Incorporated', 'Foundation',
            r'Corp\.?', 'Corporation', 'SA', r'S\.A\.?', 'SIA', 'BV', r'B\.V\.?',
            'NV', r'N\.V\.?', 'PLC', 'Limited', r'Pvt\.?\s+Ltd\.?', 'SARL']
        pattern_match = [
            'LLC', 'L.L.C', 'AG', 'A.G', 'GmbH', 'Pty',
            'Ltd', 'Pte', 'Inc', 'INC', 'Foundation',
            'Corp', 'SA', 'S.A', 'SIA', 'BV', 'B.V',
            'NV', 'N.V', 'PLC', 'Limited', 'Pvt.', 'SARL']

        pattern_suffix = r"(?=[ \.,:<\)\'\"\n\r]|$)"

        # Filter out anything from the company name which matches the below
        filterpatterns = [
            "Copyright",
            r"\d{4}"  # To catch years
        ]

        # Don't re-parse company names
        if eventName in ["COMPANY_NAME", "AFFILIATE_COMPANY_NAME"]:
            return

        if eventName == "TARGET_WEB_CONTENT" and self.opts['filterjscss']:
            path = urllib.parse.urlparse(event.actualSource or '').path.lower()
            if path.endswith(('.js', '.mjs', '.css')):
                self.debug("Ignoring web content from CSS/JS.")
                return

        self.debug(f"Received event, {eventName}, from {srcModuleName} ({len(eventData)} bytes)")

        # Only look at the organisation (O=) of the certificate subject,
        # for example "CN=www.paypal.com,O=PayPal\, Inc.,L=San Jose,ST=California,C=US"
        if eventName == "SSL_CERTIFICATE_ISSUED":
            org = self.certificateOrganization(eventData)
            if org:
                eventData = org
            else:
                self.debug("Couldn't find 'O=' in certificate subject, proceeding anyway...")

        # Find chunks of text containing what might be a company name first.
        # This is to avoid running very expensive regexps on large chunks of
        # data.
        # Each chunk must hold the longest suffix form found from a match
        # ("Corp" -> "Corporation", "Inc" -> "Incorporated", "Pty" -> "Pty. Ltd.")
        # plus the character after it.
        chunks = list()
        for pat in pattern_match:
            m = eventData.find(pat)
            while m >= 0:
                start = max(m - 50, 0)
                end = min(m + 20, len(eventData))
                chunks.append(eventData[start:end])
                m = eventData.find(pat, m + len(pat))

        myres = list()
        for chunk in chunks:
            for pat in pattern_match_re:
                matches = re.findall(pattern_prefix + "(" + pat + ")" + pattern_suffix, chunk, re.MULTILINE | re.DOTALL)
                for match in matches:
                    matched = 0
                    for m in match:
                        if len(m) > 0:
                            matched += 1
                    if matched <= 1:
                        continue

                    fullcompany = ""
                    for m in match:
                        flt = False
                        for f in filterpatterns:
                            if re.match(f, m):
                                flt = True
                        if not flt:
                            fullcompany += m + " "

                    fullcompany = re.sub(r"\s+", " ", fullcompany.strip())

                    self.info("Found company name: " + fullcompany)

                    if fullcompany in myres:
                        self.debug("Already found from this source.")
                        continue

                    myres.append(fullcompany)

                    if "AFFILIATE_" in eventName:
                        etype = "AFFILIATE_COMPANY_NAME"
                    else:
                        etype = "COMPANY_NAME"

                    evt = SpiderFootEvent(etype, fullcompany, self.__name__, event)
                    if event.moduleDataSource:
                        evt.moduleDataSource = event.moduleDataSource
                    else:
                        evt.moduleDataSource = "Unknown"
                    self.notifyListeners(evt)

# End of sfp_company class
