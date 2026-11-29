# -------------------------------------------------------------------------------
# Name:        sfp_whatcms
# Purpose:     SpiderFoot plug-in to check which web technology is used
#              on a target website using WhatCMS API.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2019-06-01
# Copyright:   (c) bcoles 2019
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_whatcms(SpiderFootPlugin):

    meta = {
        'name': "WhatCMS",
        'summary': "Check web technology using WhatCMS.org API.",
        'flags': ["apikey", "slow"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Content Analysis"],
        'dataSource': {
            'website': "https://whatcms.org/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://whatcms.org/API",
                "https://whatcms.org/Documentation",
                "https://whatcms.org/Subscriptions?cmd=PlanOptions"
            ],
            'apiKeyInstructions': [
                "Visit https://whatcms.org/API",
                "Register a free account",
                "Navigate to https://whatcms.org/APIKey",
                "The API key is listed under 'Your API Key'"
            ],
            'favIcon': "https://whatcms.org/themes/what_bootstrap4/favicon.ico",
            'logo': "https://whatcms.org/themes/what_bootstrap4/favicon.ico",
            'description': "Detect what CMS a site is using.",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        # WhatCMS allows up to 20 seconds for responses to complete
        'timeout': 25,
        # Plans - https://whatcms.org/Subscriptions?cmd=PlanOptions
        # Free:   1 request per 10 seconds
        # $10/mo: 1 request per 5 seconds
        # $20/mo: 1 request per 2 seconds
        # $40/mo: 1 request per second
        'delay': 10
    }

    # Option descriptions
    optdescs = {
        'api_key': 'WhatCMS API key',
        'timeout': 'Query timeout, in seconds.',
        'delay': 'Delay between requests, in seconds.'
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['DOMAIN_NAME']

    # What events this module produces
    def producedEvents(self):
        return ['RAW_RIR_DATA', 'WEBSERVER_TECHNOLOGY']

    # Query WhatCMS API for the web technology used by the specified URL
    # https://whatcms.org/Documentation
    def queryCmsTechnology(self, qry):
        params = {
            'key': self.opts['api_key'],
            'url': qry.encode('raw_unicode_escape').decode("ascii", errors='replace')
        }

        res = self.sf.fetchUrl('https://whatcms.org/API/Tech?' + urllib.parse.urlencode(params),
                               timeout=self.opts['timeout'],
                               useragent=self.opts['_useragent'])

        time.sleep(self.opts['delay'])

        return self.parseApiResponse(res)

    # Parse API response
    # https://whatcms.org/Documentation#toc-result-codes
    def parseApiResponse(self, res: dict):
        if not res:
            self.error("No response from WhatCMS.org.")
            return None

        if res['code'] != '200':
            self.error(f"Unexpected reply from WhatCMS.org: {res['code']}")
            self.errorState = True
            return None

        if res['content'] is None:
            self.debug('No response from WhatCMS.org')
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict):
            self.debug('Unexpected response from WhatCMS.org')
            return None

        result = data.get('result')
        if not isinstance(result, dict):
            self.error('API error: no results')
            return None

        code = str(result.get('code'))
        msg = result.get('msg') or 'Unknown error'

        if code == '200':
            return data

        # Per-URL outcomes: nothing detected or the URL could not be checked
        # (203/204 are the theme endpoint's "not WordPress"/"theme not found")
        if code in ['111', '113', '201', '202', '203', '204']:
            self.debug(f"WhatCMS.org: {msg} (code {code})")
            return None

        # Key, quota, rate limit and account errors are fatal for the scan:
        # 0 server failure, 100-102 key errors, 120/124 rate limited,
        # 121/125 monthly quota exceeded, 123 account disabled
        self.error(f"WhatCMS.org API error: {msg} (code {code})")
        self.errorState = True
        return None

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        if self.opts['api_key'] == '':
            self.error('You enabled sfp_whatcms but did not set an API key!')
            self.errorState = True
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        data = self.queryCmsTechnology(eventData)

        if data is None:
            self.debug('No web technology found for ' + eventData)
            return

        results = data.get('results')

        if not results or not isinstance(results, list):
            self.debug('No web technology found for ' + eventData)
            return

        evt = SpiderFootEvent('RAW_RIR_DATA', str(results), self.__name__, event)
        self.notifyListeners(evt)

        techs = list()
        for result in results:
            if not isinstance(result, dict) or not result.get('name'):
                self.debug('No web technology found for ' + eventData)
                continue

            software = ' '.join([str(_f) for _f in [result.get('name'), result.get('version')] if _f])
            if software in techs:
                continue
            techs.append(software)

            evt = SpiderFootEvent('WEBSERVER_TECHNOLOGY', software, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_whatcms class
