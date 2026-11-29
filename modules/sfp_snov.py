# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_snov
# Purpose:      Spiderfoot plugin to search Snov.IO API for emails
#               associated to target domain
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     16/05/2020
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_snov(SpiderFootPlugin):

    meta = {
        'name': "Snov",
        'summary': "Gather available email IDs from identified domains",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://snov.io/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://snov.io/api"
            ],
            'apiKeyInstructions': [
                "Visit https://snov.io",
                "Register a free account",
                "Navigate to https://app.snov.io/account/api",
                "The API key combination is listed under 'API User ID' and 'API Secret'"
            ],
            'favIcon': "https://snov.io/img/favicon/favicon-96x96.png",
            'logo': "https://snov.io/img/favicon/favicon-96x96.png",
            'description': "Snov.io API allows to get a list of all emails from a particular domain, "
            "find email addresses by name and domain, verify emails, add prospects to a list, "
            "change a recipient's status and more.",
        }
    }

    opts = {
        'api_key_client_id': '',
        'api_key_client_secret': '',
        'max_pages': 10,
    }

    # Option descriptions. Delete any options not applicable to this module.
    optdescs = {
        'api_key_client_id': "Snov.io API Client ID",
        'api_key_client_secret': "Snov.io API Client Secret",
        'max_pages': "Maximum number of result pages (up to 50 e-mail addresses and 1 credit each) to request per domain.",
    }

    results = None
    errorState = False

    # Domain search tasks run asynchronously: poll the result this many
    # times, this many seconds apart, before giving up on a page.
    pollAttempts = 6
    pollInterval = 5

    baseUrl = "https://api.snov.io"

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.accessToken = None
        self.accessTokenExpiry = 0

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    # For a list of all events, check sfdb.py.
    def watchedEvents(self):
        return ["DOMAIN_NAME", "INTERNET_NAME"]

    # What events this module produces
    def producedEvents(self):
        return ["EMAILADDR", "EMAILADDR_GENERIC", "RAW_RIR_DATA"]

    def parseJson(self, res):
        if not res['content']:
            return None
        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response from snov.io: {e}")
            return None
        if not isinstance(data, dict):
            return None
        return data

    def checkResponse(self, res, action):
        """Return True for an HTTP 200; log, and stop the scan on auth failures, otherwise."""
        if res['code'] == '200':
            return True

        if res['code'] in ['401', '403']:
            self.error(f"snov.io rejected the access token while trying to {action} (HTTP {res['code']})")
            self.errorState = True
            return False

        if res['code'] == '402':
            self.error(f"Out of snov.io credits while trying to {action}")
            self.errorState = True
            return False

        if res['code'] == '429':
            self.error(f"You are being rate-limited by snov.io while trying to {action}")
            return False

        self.error(f"Unexpected HTTP response code {res['code']} from snov.io while trying to {action}")
        return False

    # Get Authentication token from Snov.IO API
    def queryAccessToken(self):
        if self.accessToken and time.time() < self.accessTokenExpiry:
            return self.accessToken

        params = {
            'grant_type': "client_credentials",
            'client_id': self.opts['api_key_client_id'],
            'client_secret': self.opts['api_key_client_secret']
        }

        headers = {
            'Accept': "application/json",
            'Content-Type': "application/x-www-form-urlencoded",
        }

        res = self.sf.fetchUrl(
            f"{self.baseUrl}/v1/oauth/access_token",
            postData=urllib.parse.urlencode(params),
            headers=headers,
            timeout=30,
            useragent=self.opts['_useragent']
        )

        data = self.parseJson(res) if res['code'] == '200' else None
        accessToken = data.get('access_token') if data else None

        if not accessToken:
            self.error("No access token received from snov.io for the provided Client ID and/or Client Secret")
            self.errorState = True
            return None

        try:
            expiresIn = int(data.get('expires_in', 3600))
        except (TypeError, ValueError):
            expiresIn = 3600

        self.accessToken = str(accessToken)
        self.accessTokenExpiry = time.time() + max(expiresIn - 60, 0)
        return self.accessToken

    def startDomainEmails(self, domain, accessToken, nextId=None):
        """Start a domain e-mails search task and return its task hash."""
        params = {'domain': domain}
        if nextId:
            params['next'] = nextId

        headers = {
            'Accept': "application/json",
            'Authorization': f"Bearer {accessToken}",
            'Content-Type': "application/x-www-form-urlencoded",
        }

        res = self.sf.fetchUrl(
            f"{self.baseUrl}/v2/domain-search/domain-emails/start",
            postData=urllib.parse.urlencode(params),
            headers=headers,
            timeout=30,
            useragent=self.opts['_useragent']
        )

        if not self.checkResponse(res, f"search e-mail addresses for {domain}"):
            return None

        data = self.parseJson(res)
        if not data:
            return None

        taskHash = str((data.get('meta') or {}).get('task_hash') or '')
        if not re.fullmatch(r'[A-Za-z0-9]+', taskHash):
            self.debug(f"No task hash in snov.io response for {domain}")
            return None

        return taskHash

    def domainEmailsResult(self, taskHash, accessToken):
        """Fetch the result of a domain e-mails search task, waiting while it is in progress."""
        headers = {
            'Accept': "application/json",
            'Authorization': f"Bearer {accessToken}",
        }

        for attempt in range(self.pollAttempts):
            if attempt:
                time.sleep(self.pollInterval)

            if self.checkForStop():
                return None

            res = self.sf.fetchUrl(
                f"{self.baseUrl}/v2/domain-search/domain-emails/result/{taskHash}",
                headers=headers,
                timeout=30,
                useragent=self.opts['_useragent']
            )

            if not self.checkResponse(res, "fetch domain e-mail results"):
                return None

            data = self.parseJson(res)
            if not data:
                return None

            if data.get('status') == 'completed':
                return data

            self.debug(f"snov.io task {taskHash} is {data.get('status')}, waiting")

        self.info(f"snov.io task {taskHash} did not complete in time")
        return None

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Always check if the API key is set and complain if it isn't, then set
        # self.errorState to avoid this being a continual complaint during the scan.
        if self.opts['api_key_client_id'] == "" or self.opts['api_key_client_secret'] == "":
            self.error("You enabled sfp_snov but did not set a Client ID and/or Client Secret")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        # Get access token from Snov IO API
        accessToken = self.queryAccessToken()
        if not accessToken:
            return

        nextId = None
        for page in range(int(self.opts['max_pages'])):
            if self.checkForStop():
                return

            taskHash = self.startDomainEmails(eventData, accessToken, nextId)
            if not taskHash:
                break

            data = self.domainEmailsResult(taskHash, accessToken)
            if not data:
                break

            records = data.get('data')
            if not isinstance(records, list) or not records:
                self.debug(f"No email address found for {eventData}")
                break

            evt = SpiderFootEvent("RAW_RIR_DATA", json.dumps(data), self.__name__, event)
            self.notifyListeners(evt)

            for record in records:
                if not isinstance(record, dict):
                    continue

                email = str(record.get('email') or '').strip()
                if not email or email in self.results:
                    continue

                if not SpiderFootHelpers.validEmail(email):
                    continue

                self.results[email] = True

                if email.split("@")[0] in self.opts['_genericusers'].split(","):
                    evttype = "EMAILADDR_GENERIC"
                else:
                    evttype = "EMAILADDR"

                evt = SpiderFootEvent(evttype, email, self.__name__, event)
                self.notifyListeners(evt)

            # Determine whether another page of data exists
            nextId = (data.get('meta') or {}).get('next')
            if not nextId:
                break

# End of sfp_snov class
