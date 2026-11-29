# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_pgp
# Purpose:      SpiderFoot plug-in for looking up e-mail addresses in PGP
#               key servers as well as finding e-mail addresses belonging to
#               your target.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     17/02/2015
# Copyright:   (c) Steve Micallef 2015
# Licence:     MIT
# -------------------------------------------------------------------------------

import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_pgp(SpiderFootPlugin):

    meta = {
        'name': "PGP Key Servers",
        'summary': "Look up domains and e-mail addresses in PGP public key servers.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Public Registries"]
    }

    results = None
    errorState = False

    # Sample key servers (HKP, draft-shaw-openpgp-hkp):
    # https://keyserver.ubuntu.com (Hockeypuck)
    # https://the.earth.li (onak)
    #
    # op=index lists keys and their user IDs; op=vindex would add every
    # signature, and onak prints the signer's user ID next to each one, so
    # e-mail addresses of unrelated signers would be reported.

    opts = {
        'retrieve_keys': True,
        'keyserver_search1': "https://keyserver.ubuntu.com/pks/lookup?fingerprint=on&op=index&search=",
        'keyserver_fetch1': "https://keyserver.ubuntu.com/pks/lookup?op=get&search=",
        'keyserver_search2': "https://the.earth.li/pks/lookup?fingerprint=on&op=index&search=",
        'keyserver_fetch2': "https://the.earth.li/pks/lookup?op=get&search="
    }

    optdescs = {
        'retrieve_keys': "Retrieve PGP keys.",
        'keyserver_search1': "PGP public key server URL to find e-mail addresses on a domain. Domain will get appended.",
        'keyserver_fetch1': "PGP public key server URL to find the public key for an e-mail address. Email address will get appended.",
        'keyserver_search2': "Backup PGP public key server URL to find e-mail addresses on a domain. Domain will get appended.",
        'keyserver_fetch2': "Backup PGP public key server URL to find the public key for an e-mail address. Email address will get appended."
    }

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['INTERNET_NAME', "EMAILADDR", "DOMAIN_NAME"]

    def producedEvents(self):
        return ["EMAILADDR", "EMAILADDR_GENERIC", "AFFILIATE_EMAILADDR", "PGP_KEY"]

    def queryKeyserver(self, url, qry):
        if not url:
            return None

        res = self.sf.fetchUrl(
            url + urllib.parse.quote(qry, safe='@'),
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent']
        )

        if not res or not res['content']:
            return None

        # Hockeypuck answers 404 when nothing matches and 500 when a search
        # matches too many keys; either way the backup server gets a try.
        if res['code'] != "200":
            self.debug(f"Key server returned HTTP {res['code']} for {qry}")
            return None

        return res

    def queryDomain(self, keyserver_search_url, qry):
        return self.queryKeyserver(keyserver_search_url, qry)

    def queryEmail(self, keyserver_fetch_url, qry):
        return self.queryKeyserver(keyserver_fetch_url, qry)

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {event.module}")

        if not self.opts['keyserver_search1'] and not self.opts['keyserver_search2']:
            self.error(f"You enabled {self.__class__.__name__} but did not set key server URLs")
            self.errorState = True
            return

        # Get e-mail addresses on this domain
        if eventName in ["DOMAIN_NAME", "INTERNET_NAME"]:
            res = self.queryDomain(self.opts['keyserver_search1'], eventData)

            if not res:
                res = self.queryDomain(self.opts['keyserver_search2'], eventData)

            if not res:
                return

            emails = SpiderFootHelpers.extractEmailsFromText(res['content'])
            self.info(f"Found {len(emails)} email addresses")

            for email in emails:
                if email.split("@")[0] in self.opts['_genericusers'].split(","):
                    evttype = "EMAILADDR_GENERIC"
                else:
                    evttype = "EMAILADDR"

                mailDom = email.lower().split('@')[1]
                if not self.getTarget().matches(mailDom):
                    evttype = "AFFILIATE_EMAILADDR"

                self.debug(f"Found e-mail address: {email}")
                evt = SpiderFootEvent(evttype, email, self.__name__, event)
                self.notifyListeners(evt)

        if eventName == "EMAILADDR" and self.opts['retrieve_keys']:
            res = self.queryEmail(self.opts['keyserver_fetch1'], eventData)

            if not res:
                res = self.queryEmail(self.opts['keyserver_fetch2'], eventData)

            if not res:
                return

            keys = SpiderFootHelpers.extractPgpKeysFromText(res['content'])
            self.info(f"Found {len(keys)} public PGP keys")

            for key in keys:
                self.debug(f"Found public key: {key}")
                evt = SpiderFootEvent("PGP_KEY", key, self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_pgp class
