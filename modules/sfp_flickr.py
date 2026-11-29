# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_flickr
# Purpose:     Search Flickr API for domains, URLs and emails related to the
#              specified domain.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2018-10-08
# Copyright:   (c) bcoles 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_flickr(SpiderFootPlugin):

    meta = {
        'name': "Flickr",
        'summary': "Search Flickr for domains, URLs and emails related to the specified domain.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Social Media"],
        'dataSource': {
            'website': "https://www.flickr.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://www.flickr.com/services/api/",
                "https://www.flickr.com/services/api/flickr.photos.search.html",
                "https://www.flickr.com/services/api/response.json.html",
                "https://www.flickr.com/services/api/tos/"
            ],
            'apiKeyInstructions': [
                "Visit https://www.flickr.com/services/apps/create/apply/ and sign in with a Flickr account",
                "Apply for a non-commercial key (Flickr may require an active Flickr Pro subscription to issue new keys)",
                "Describe your application and accept the Flickr API terms of use",
                "The API key is shown as 'Key' on the page that follows (the 'Secret' is not needed)"
            ],
            'favIcon': "https://combo.staticflickr.com/pw/favicon.ico",
            'logo': "https://combo.staticflickr.com/pw/favicon.ico",
            'description': "Flickr is an online photo management and sharing application.\n "
                           "On Flickr, members upload photos, share them securely, supplement their photos with "
                           "metadata like license information, geo-location, people, tags, etc., "
                           "and interact with their family, friends, contacts or anyone in the community. "
                           "The Flickr API requires an API key; Flickr may charge for commercial "
                           "keys or for usage over a certain rate.",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'pause': 1,
        'per_page': 100,
        'maxpages': 20,
        'dns_resolve': True,
    }

    # Option descriptions
    optdescs = {
        'api_key': "Flickr API key.",
        'pause': "Number of seconds to pause between fetches.",
        'per_page': "Maximum number of results per page (Flickr allows up to 500).",
        'maxpages': "Maximum number of pages of results to fetch.",
        'dns_resolve': "DNS resolve each identified domain.",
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
        return ["DOMAIN_NAME"]

    # What events this module produces
    def producedEvents(self):
        return ["EMAILADDR", "EMAILADDR_GENERIC", "INTERNET_NAME",
                "INTERNET_NAME_UNRESOLVED", "DOMAIN_NAME", "LINKED_URL_INTERNAL"]

    # Query the REST API
    # https://www.flickr.com/services/api/flickr.photos.search.html
    def query(self, qry, page=1, per_page=100):
        params = {
            "method": "flickr.photos.search",
            "api_key": self.opts['api_key'],
            "text": qry.encode('raw_unicode_escape').decode("ascii", errors='replace'),
            "sort": "relevance",
            "content_type": "7",
            "extras": "description,owner_name,path_alias",
            "per_page": str(per_page),
            "page": str(page),
            "format": "json",
            "nojsoncallback": "1"
        }

        res = self.sf.fetchUrl("https://www.flickr.com/services/rest/?" + urllib.parse.urlencode(params),
                               useragent=self.opts['_useragent'],
                               timeout=self.opts['_fetchtimeout'])

        time.sleep(self.opts['pause'])

        if res['code'] != '200':
            self.error(f"Unexpected HTTP response code {res['code']} from Flickr")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict):
            self.debug("Unexpected JSON response from Flickr")
            return None

        if data.get('stat') != "ok":
            # Error codes: https://www.flickr.com/services/api/flickr.photos.search.html
            code = str(data.get('code'))
            self.error(f"Flickr API error {code}: {data.get('message')}")
            if code in ['100', '105']:
                # 100: invalid or expired key, 105: service unavailable
                self.errorState = True
            return None

        return data

    # Text fields of a photo record that may hold e-mail addresses or URLs
    def photoText(self, photo):
        if not isinstance(photo, dict):
            return ""

        texts = list()
        for field in ['title', 'ownername', 'path_alias']:
            value = photo.get(field)
            if isinstance(value, str):
                texts.append(value)

        description = photo.get('description')
        if isinstance(description, dict):
            description = description.get('_content')
        if isinstance(description, str):
            texts.append(description)

        return "\n".join(texts)

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked")
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if srcModuleName == 'sfp_flickr':
            self.debug(f"Ignoring {eventData}, from self.")
            return

        if self.errorState:
            return

        if not self.opts['api_key']:
            self.error("You enabled sfp_flickr but did not set an API key!")
            self.errorState = True
            return

        # Query API for event data
        hosts = list()
        page = 1
        pages = self.opts['maxpages']
        per_page = self.opts['per_page']
        while page <= pages:
            if self.checkForStop():
                return

            if self.errorState:
                return

            data = self.query(eventData, page=page, per_page=per_page)

            if data is None:
                return

            photos = data.get('photos')

            if not photos or not isinstance(photos, dict):
                self.debug("No search results.")
                return

            # Calculate number of pages to retrieve
            try:
                result_pages = int(photos.get('pages', 0))
            except (TypeError, ValueError):
                result_pages = 0

            if result_pages < pages:
                pages = result_pages

            if 'max_allowed_pages' in photos:
                try:
                    allowed_pages = int(photos.get('max_allowed_pages', 0))
                except (TypeError, ValueError):
                    allowed_pages = pages
                if pages > allowed_pages:
                    pages = allowed_pages

            self.info(f"Parsing page {page} of {pages}")

            # Extract data
            for photo in photos.get('photo') or list():
                text = self.photoText(photo)
                emails = SpiderFootHelpers.extractEmailsFromText(text)
                for email in emails:
                    if email in self.results:
                        continue

                    mail_domain = email.lower().split('@')[1]

                    if not self.getTarget().matches(mail_domain, includeChildren=True, includeParents=True):
                        self.debug(f"Skipped unrelated address: {email}")
                        continue

                    self.info("Found e-mail address: " + email)
                    if email.split("@")[0] in self.opts['_genericusers'].split(","):
                        evttype = "EMAILADDR_GENERIC"
                    else:
                        evttype = "EMAILADDR"

                    evt = SpiderFootEvent(evttype, email, self.__name__, event)
                    self.notifyListeners(evt)
                    self.results[email] = True

                links = SpiderFootHelpers.extractUrlsFromText(text)
                for link in links:
                    if link in self.results:
                        continue

                    host = self.sf.urlFQDN(link)

                    if not self.getTarget().matches(host, includeChildren=True, includeParents=True):
                        self.debug(f"Skipped unrelated URL: {link}")
                        continue

                    hosts.append(host)

                    self.debug(f"Found a URL: {link}")
                    evt = SpiderFootEvent('LINKED_URL_INTERNAL', link, self.__name__, event)
                    self.notifyListeners(evt)
                    self.results[link] = True

            page += 1

        for host in set(hosts):
            if self.checkForStop():
                return

            if self.errorState:
                return

            if self.opts['dns_resolve'] and not self.sf.resolveHost(host) and not self.sf.resolveHost6(host):
                self.debug(f"Host {host} could not be resolved")
                evt = SpiderFootEvent("INTERNET_NAME_UNRESOLVED", host, self.__name__, event)
                self.notifyListeners(evt)
                continue

            evt = SpiderFootEvent("INTERNET_NAME", host, self.__name__, event)
            self.notifyListeners(evt)
            if self.sf.isDomain(host, self.opts["_internettlds"]):
                evt = SpiderFootEvent("DOMAIN_NAME", host, self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_flickr class
