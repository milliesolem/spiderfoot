# -------------------------------------------------------------------------------
# Name:        sfp_gravatar
# Purpose:     SpiderFoot plug-in to search the Gravatar REST API for an email
#              address and retrieve user information, including username, name,
#              phone numbers, contact email, crypto wallets and verified accounts.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2019-05-26
# Copyright:   (c) bcoles 2019
# Licence:     MIT
# -------------------------------------------------------------------------------

import hashlib
import json
import re
import time

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_gravatar(SpiderFootPlugin):

    meta = {
        'name': "Gravatar",
        'summary': "Retrieve user information from Gravatar API.",
        'flags': ["apikey-optional"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Social Media"],
        'dataSource': {
            'website': "https://gravatar.com/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://docs.gravatar.com/rest/getting-started/",
                "https://api.gravatar.com/v3/openapi"
            ],
            'apiKeyInstructions': [
                "An API key is optional: without one Gravatar returns a reduced profile (at most 4 verified accounts, no contact or payment details)",
                "Log in to your Gravatar account",
                "Visit the Developer Dashboard at https://gravatar.com/developers/",
                "Select 'Create New Application', fill in the required data and follow the flow",
                "Copy the API key shown for the application"
            ],
            'favIcon': "https://gravatar.com/favicon.ico",
            'logo': "https://gravatar.com/favicon.ico",
            'description': "Your Gravatar is an image that follows you from site to site "
            "appearing beside your name when you do things like comment or post on a blog.\n"
            "A Gravatar is a Globally Recognized Avatar. You upload it and create your profile just once, "
            "and then when you participate in any Gravatar-enabled site, your Gravatar image will automatically follow you there.",
        }
    }

    # Default options
    opts = {
        'api_key': ''
    }

    # Option descriptions
    optdescs = {
        'api_key': "Optional Gravatar API key. Without one only the public part of a profile is returned."
    }

    results = None
    reportedUsers = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.reportedUsers = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['EMAILADDR']

    # What events this module produces
    def producedEvents(self):
        return ['RAW_RIR_DATA', 'USERNAME',
                'EMAILADDR', 'EMAILADDR_GENERIC', 'PHONE_NUMBER',
                'SOCIAL_MEDIA', 'BITCOIN_ADDRESS', 'ETHEREUM_ADDRESS']

    # Query the Gravatar REST API for the specified email address
    # https://docs.gravatar.com/rest/getting-started/
    def query(self, qry):
        # Profiles are keyed by the SHA256 hash of the trimmed, lower-cased address
        email_hash = hashlib.sha256(qry.strip().lower().encode('utf-8', errors='replace')).hexdigest()

        headers = {
            'Accept': 'application/json'
        }

        if self.opts['api_key']:
            headers['Authorization'] = f"Bearer {self.opts['api_key']}"

        res = self.sf.fetchUrl(f"https://api.gravatar.com/v3/profiles/{email_hash}",
                               timeout=self.opts['_fetchtimeout'],
                               useragent=self.opts['_useragent'],
                               headers=headers)

        time.sleep(1)

        if res['content'] is None:
            self.debug('No response from gravatar.com')
            return None

        if res['code'] == '404':
            return None

        if res['code'] in ['401', '403']:
            self.error("Gravatar rejected the API key.")
            self.errorState = True
            return None

        if res['code'] == '429':
            self.error("Gravatar API rate limit exceeded.")
            return None

        if res['code'] != '200':
            self.debug(f"Unexpected HTTP response code {res['code']} from Gravatar")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict) or not data.get('hash'):
            return None

        return data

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

        data = self.query(eventData)

        if data is None:
            self.debug("No user information found for " + eventData)
            return

        evt = SpiderFootEvent("RAW_RIR_DATA", json.dumps(data), self.__name__, event)
        self.notifyListeners(evt)

        # The profile URL ends with the user's chosen profile slug
        profile_url = data.get('profile_url')
        if isinstance(profile_url, str):
            m = re.match(r'^https?://(?:[a-z]{2}\.)?gravatar\.com/([^/?#]+)/?$', profile_url)
            if m and m.group(1) not in self.reportedUsers:
                un = m.group(1)
                evt = SpiderFootEvent("USERNAME", un, self.__name__, event)
                self.notifyListeners(evt)
                self.reportedUsers[un] = True

        # first_name, last_name and is_organization are only returned to authenticated requests
        names = list()
        if data.get('is_organization') is True:
            self.debug(f"Gravatar profile for {eventData} is an organisation, not reporting its name")
        else:
            if data.get('first_name') and data.get('last_name'):
                names.append(f"{data.get('first_name')} {data.get('last_name')}")
            if data.get('display_name'):
                names.append(data.get('display_name'))

        for full_name in dict.fromkeys(names):
            evt = SpiderFootEvent("RAW_RIR_DATA", f"Possible full name: {full_name}", self.__name__, event)
            self.notifyListeners(evt)

        # TODO: re-enable once location validation is implemented
        # location can not be trusted
        # if data.get('location'):
        #     location = data.get('location')
        #     if len(location) < 3 or len(location) > 100:
        #         self.debug("Skipping likely invalid location.")
        #     else:
        #         evt = SpiderFootEvent("GEOINFO", location, self.__name__, event)
        #         self.notifyListeners(evt)

        contact_info = data.get('contact_info')
        if isinstance(contact_info, dict):
            for field in ['cell_phone', 'work_phone', 'home_phone']:
                number = contact_info.get(field)
                if number:
                    evt = SpiderFootEvent("PHONE_NUMBER", number, self.__name__, event)
                    self.notifyListeners(evt)

            em = contact_info.get('email')
            if em and SpiderFootHelpers.validEmail(em) and em.lower() != eventData.lower():
                if em.split("@")[0] in self.opts['_genericusers'].split(","):
                    evttype = "EMAILADDR_GENERIC"
                else:
                    evttype = "EMAILADDR"

                evt = SpiderFootEvent(evttype, em, self.__name__, event)
                self.notifyListeners(evt)

        verified_accounts = data.get('verified_accounts')
        if isinstance(verified_accounts, list):
            for account in verified_accounts:
                if not isinstance(account, dict):
                    continue
                if account.get('is_hidden'):
                    continue
                url = account.get('url')
                platform = account.get('service_type')
                if platform and url:
                    t = platform.capitalize() + ": <SFURL>" + url + "</SFURL>"
                    evt = SpiderFootEvent("SOCIAL_MEDIA", t, self.__name__, event)
                    self.notifyListeners(evt)

        payments = data.get('payments')
        if isinstance(payments, dict) and isinstance(payments.get('crypto_wallets'), list):
            for wallet in payments.get('crypto_wallets'):
                if not isinstance(wallet, dict):
                    continue
                label = str(wallet.get('label', '')).strip().lower()
                address = wallet.get('address')
                if not address:
                    continue
                if label in ['btc', 'bitcoin']:
                    evttype = "BITCOIN_ADDRESS"
                elif label in ['eth', 'ethereum']:
                    evttype = "ETHEREUM_ADDRESS"
                else:
                    continue
                evt = SpiderFootEvent(evttype, address, self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_gravatar class
