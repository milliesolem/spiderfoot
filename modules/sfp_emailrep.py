# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_emailrep
# Purpose:      Searches EmailRep.io for email address reputation.
#
# Author:      <bcoles[at]gmail[.]com>
#
# Created:     2019-08-07
# Copyright:   (c) bcoles 2019
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_emailrep(SpiderFootPlugin):

    meta = {
        'name': "EmailRep",
        'summary': "Search EmailRep.io for email address reputation.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://emailrep.io/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://docs.sublime.security/reference/emailrep-introduction",
                "https://docs.sublime.security/reference/get_-email"
            ],
            'apiKeyInstructions': [
                "EmailRep is operated by Sublime Security; the unauthenticated API is disabled "
                "and new keys are no longer being issued",
                "Existing keys keep working under the limits attached to them",
                "Enter your existing EmailRep key (not a Sublime platform key)"
            ],
            'favIcon': "https://emailrep.io/assets/img/favicon.png",
            'logo': "https://emailrep.io/assets/img/logo-light.png",
            'description': "Illuminate the \"reputation\" behind an email address.\n"
            "EmailRep uses hundreds of factors like domain age, traffic rankings, "
            "presence on social media sites, professional networking sites, personal connections, "
            "public records, deliverability, data breaches, dark web credential leaks, "
            "phishing emails, threat actor emails, and more to answer these types of questions.",
        }
    }

    opts = {
        'api_key': '',
    }

    optdescs = {
        'api_key': 'EmailRep API key.',
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['EMAILADDR']

    def producedEvents(self):
        return ['RAW_RIR_DATA', 'EMAILADDR_COMPROMISED', 'MALICIOUS_EMAILADDR']

    # https://docs.sublime.security/reference/get_-email
    def query(self, qry):
        headers = {
            'Accept': "application/json",
            'Key': self.opts['api_key']
        }

        # A User-Agent identifying the application is required (403 without one).
        res = self.sf.fetchUrl(
            'https://emailrep.io/' + urllib.parse.quote(qry, safe='@'),
            headers=headers,
            useragent='SpiderFoot',
            timeout=self.opts['_fetchtimeout']
        )

        # Rate limits are low and set per key, on a rolling 24-hour window
        time.sleep(1)

        if not res or res['content'] is None:
            return None

        if res['code'] == '400':
            self.debug(f"EmailRep rejected {qry} as an invalid e-mail address")
            return None

        if res['code'] == '404':
            self.debug(f"No EmailRep results for {qry}")
            return None

        if res['code'] == '401':
            self.error('API error: Invalid API key')
            self.errorState = True
            return None

        if res['code'] == '429':
            self.error('API error: Too Many Requests (daily quota for this key exhausted)')
            self.errorState = True
            return None

        if res['code'] != '200':
            self.error(f"Unexpected reply from EmailRep.io: {res['code']}")
            self.errorState = True
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict):
            return None

        return data

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        # The unauthenticated API is disabled and answers every request with HTTP 429.
        if self.opts['api_key'] == '':
            self.error("You enabled sfp_emailrep but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        res = self.query(eventData)

        if res is None:
            return

        details = res.get('details')

        if not isinstance(details, dict):
            return

        credentials_leaked = details.get('credentials_leaked')
        if credentials_leaked:
            evt = SpiderFootEvent('EMAILADDR_COMPROMISED', eventData + " [Unknown]", self.__name__, event)
            self.notifyListeners(evt)

        malicious_activity = details.get('malicious_activity')
        if malicious_activity:
            evt = SpiderFootEvent('MALICIOUS_EMAILADDR', 'EmailRep [' + eventData + ']', self.__name__, event)
            self.notifyListeners(evt)

        if malicious_activity or credentials_leaked:
            evt = SpiderFootEvent('RAW_RIR_DATA', str(res), self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_emailrep class
