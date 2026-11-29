# -------------------------------------------------------------------------------
# Name:        sfp_grayhatwarfare
# Purpose:     Find bucket names matching the keyword extracted from a domain from Grayhat API.
#
# Author:      <krishnasis@hotmail.com>
#
# Created:     24-01-2021
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

# Where the provider part of a bucket URL starts: AWS, Azure, Google Cloud,
# Digital Ocean Spaces and Alibaba Cloud (the "type" values of the API).
PROVIDER_MARKERS = ['.s3.', '.s3-', '.blob.core.windows.net', '.storage.googleapis.com',
                    '.digitaloceanspaces.com', '.oss-', '.aliyuncs.com']


class sfp_grayhatwarfare(SpiderFootPlugin):

    meta = {
        'name': "Grayhat Warfare",
        'summary': "Find bucket names matching the keyword extracted from a domain from Grayhat API.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://buckets.grayhatwarfare.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://buckets.grayhatwarfare.com/docs/api/v2"
            ],
            'apiKeyInstructions': [
                "Visit https://grayhatwarfare.com/register",
                "Register an account",
                "Visit https://buckets.grayhatwarfare.com/docs/api/v2 while logged in",
                "Your API key is prefilled in the request examples, and listed in your account settings",
            ],
            'favIcon': "https://buckets.grayhatwarfare.com/assets/images/favicon.png",
            'logo': "https://buckets.grayhatwarfare.com/assets/images/logo/logo-sm.png",
            'description': "It is a searchable database of open buckets."
            "Has up to million results of each bucket."
            "Full text search with binary logic (can search for keywords and also stopwords)",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'per_page': 1000,
        'max_pages': 2,
        'pause': 1
    }

    # Option descriptions
    optdescs = {
        'api_key': 'Grayhat Warfare API key.',
        'per_page': 'Maximum number of results per page (Max: 1000).',
        'max_pages': 'Maximum number of pages to fetch.',
        'pause': 'Number of seconds to wait between each API call.'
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
        return [
            "DOMAIN_NAME",
        ]

    # What events this module produces
    def producedEvents(self):
        return [
            'CLOUD_STORAGE_BUCKET',
            'CLOUD_STORAGE_BUCKET_OPEN',
            'RAW_RIR_DATA'
        ]

    # Query Grayhat Warfare
    # https://buckets.grayhatwarfare.com/docs/api/v2 ("List/Filter buckets")
    def query(self, keyword, start, limit):
        params = urllib.parse.urlencode({
            'keywords': keyword,
            'start': start,
            'limit': limit
        })

        headers = {
            'Accept': 'application/json',
            'Authorization': f"Bearer {self.opts['api_key']}"
        }

        res = self.sf.fetchUrl(
            f"https://buckets.grayhatwarfare.com/api/v2/buckets?{params}",
            headers=headers,
            timeout=15,
            useragent=self.opts['_useragent'],
            verify=True
        )

        time.sleep(self.opts['pause'])

        if not res:
            self.error("Unable to fetch data from Grayhat Warfare API.")
            self.errorState = True
            return None

        if res['code'] in ["401", "403"]:
            self.error("Grayhat Warfare API key rejected or the account has no API access.")
            self.errorState = True
            return None

        if res['code'] == "429":
            self.error("Grayhat Warfare API rate limit exceeded.")
            self.errorState = True
            return None

        if res['code'] != "200":
            self.error(f"Unable to fetch data from Grayhat Warfare API (HTTP {res['code']}).")
            self.errorState = True
            return None

        if res['content'] is None:
            self.debug('No response from Grayhat Warfare API.')
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict):
            self.debug("Unexpected response from Grayhat Warfare API.")
            return None

        meta = data.get('meta')
        if isinstance(meta, dict) and meta.get('notice'):
            self.info(f"Grayhat Warfare: {meta['notice']}")

        return data

    def bucketLabels(self, bucket):
        """Split the bucket name of a Grayhat Warfare bucket URL into its labels.

        For example 1.photos.s3-us-west-1.amazonaws.com -> ['1', 'photos'] and
        coolstuff.blob.core.windows.net/coupons -> ['coolstuff'].
        """
        name = bucket.split('/')[0].lower()
        for marker in PROVIDER_MARKERS:
            i = name.find(marker)
            if i > 0:
                name = name[:i]
                break
        return [label for label in name.split('.') if label]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if eventData in self.results:
            return

        if self.errorState:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_grayhatwarfare but did not set an API key!")
            self.errorState = True
            return

        keyword = self.sf.domainKeyword(eventData, self.opts['_internettlds'])
        if not keyword:
            self.debug(f"Could not extract a keyword from {eventData}")
            return

        currentPage = 0
        maxPages = int(self.opts['max_pages'])
        # The API accepts a limit of 1-1000.
        perPage = min(1000, max(1, int(self.opts['per_page'])))

        while currentPage < maxPages:
            currentIndex = currentPage * perPage
            if self.checkForStop():
                return

            if self.errorState:
                break

            data = self.query(keyword=keyword, start=currentIndex, limit=perPage)

            if not data:
                return

            buckets = data.get('buckets')
            if not isinstance(buckets, list):
                return

            for row in buckets:
                if not isinstance(row, dict):
                    continue

                bucketName = row.get('bucket')
                if not bucketName:
                    continue

                labels = self.bucketLabels(bucketName)
                if not any(label.startswith(keyword) or label.endswith(keyword) for label in labels):
                    self.debug(f"Skipping {bucketName}, name does not match {keyword}")
                    continue

                if f"bucket:{bucketName}" in self.results:
                    continue
                self.results[f"bucket:{bucketName}"] = True

                evt = SpiderFootEvent('CLOUD_STORAGE_BUCKET', bucketName, self.__name__, event)
                self.notifyListeners(evt)

                # Grayhat Warfare only indexes buckets it could list
                openEvt = SpiderFootEvent('CLOUD_STORAGE_BUCKET_OPEN', f"{bucketName}: {row.get('fileCount')} files found.",
                                          self.__name__, evt)
                self.notifyListeners(openEvt)

                rawEvt = SpiderFootEvent('RAW_RIR_DATA', json.dumps(row), self.__name__, event)
                self.notifyListeners(rawEvt)

            currentPage += 1

            if len(buckets) < perPage:
                break

            meta = data.get('meta')
            total = meta.get('results') if isinstance(meta, dict) else None
            if isinstance(total, int) and currentIndex + len(buckets) >= total:
                break

# End of sfp_grayhatwarfare class
