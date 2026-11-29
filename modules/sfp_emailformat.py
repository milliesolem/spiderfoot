# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_emailformat
# Purpose:      SpiderFoot plug-in for retrieving e-mail addresses
#               belonging to your target from email-format.com.
#
# Author:      <bcoles@gmail.com>
#
# Created:     29/09/2018
# Copyright:   (c) bcoles 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import re

from bs4 import BeautifulSoup

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_emailformat(SpiderFootPlugin):

    meta = {
        'name': "EmailFormat",
        'summary': "Look up e-mail addresses on email-format.com.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://www.email-format.com/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://www.email-format.com/i/api_access/",
                "https://www.email-format.com/i/api_v2/",
                "https://www.email-format.com/i/api_v1/"
            ],
            'favIcon': "https://www.google.com/s2/favicons?domain=https://www.email-format.com/",
            'logo': "https://www.google.com/s2/favicons?domain=https://www.email-format.com/",
            'description': "Save time and energy - find the email address formats in use at thousands of companies.",
        }
    }

    opts = {
    }

    optdescs = {
    }

    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['INTERNET_NAME', "DOMAIN_NAME"]

    def producedEvents(self):
        return ["EMAILADDR", "EMAILADDR_GENERIC"]

    @staticmethod
    def decodeCfEmail(encoded: str) -> str:
        """Decode an address hidden by Cloudflare's e-mail obfuscation.

        Cloudflare replaces addresses with a data-cfemail hex string whose
        first byte is an XOR key for the remaining bytes.

        Args:
            encoded (str): value of the data-cfemail attribute

        Returns:
            str: decoded e-mail address, or None if it could not be decoded
        """
        try:
            key = int(encoded[:2], 16)
            return bytes(int(encoded[i:i + 2], 16) ^ key for i in range(2, len(encoded), 2)).decode('utf-8')
        except Exception:
            return None

    def extractEmails(self, content: str) -> list:
        """Extract the addresses listed in the domain's address table.

        Args:
            content (str): HTML of an email-format.com /d/<domain>/ page

        Returns:
            list: e-mail addresses
        """
        html = BeautifulSoup(content, features="lxml")

        # The address list. The made-up "e.g." samples of each format
        # (JohnSmith@...) sit outside it and must not be reported.
        scope = html.find('table', id='domain_address_container') or html.find('tbody')
        if not scope:
            return list()

        emails = list()
        for tag in scope.find_all(attrs={'data-cfemail': True}):
            email = self.decodeCfEmail(tag['data-cfemail'])
            if email and '@' in email:
                emails.append(email)

        # Addresses that are not obfuscated
        emails.extend(SpiderFootHelpers.extractEmailsFromText(str(scope)))

        return list(dict.fromkeys(emails))

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Get e-mail addresses on this domain
        res = self.sf.fetchUrl(f"https://www.email-format.com/d/{eventData}/", timeout=self.opts['_fetchtimeout'], useragent=self.opts['_useragent'])

        if not res or res['content'] is None:
            return

        if res['code'] != '200':
            self.debug(f"Unexpected reply from email-format.com: {res['code']}")
            return

        # Domains without data are redirected to the home page (/i/main/).
        if res.get('realurl') and '/d/' not in res['realurl']:
            self.debug(f"No email-format.com data for {eventData}")
            return

        for email in self.extractEmails(res['content']):
            # Skip unrelated emails
            mailDom = email.lower().split('@')[1]
            if not self.getTarget().matches(mailDom):
                self.debug(f"Skipped address: {email}")
                continue

            # Skip masked emails
            if re.match(r"^[0-9a-f]{8}\.[0-9]{7}@", email):
                self.debug(f"Skipped address: {email}")
                continue

            self.info(f"Found e-mail address: {email}")
            if email.split("@")[0] in self.opts['_genericusers'].split(","):
                evttype = "EMAILADDR_GENERIC"
            else:
                evttype = "EMAILADDR"

            evt = SpiderFootEvent(evttype, email, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_emailformat class
