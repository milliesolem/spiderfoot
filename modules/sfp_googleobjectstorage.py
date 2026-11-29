# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_googleobjectstorage
# Purpose:      SpiderFoot plug-in for identifying potential Google Object Storage
#               buckets related to the target.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     24/01/2020
# Copyright:   (c) Steve Micallef 2020
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
import threading
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

# Hosts serving buckets path style: https://storage.googleapis.com/<bucket>/<object>
GCS_PATH_HOSTS = ["storage.googleapis.com", "storage.cloud.google.com", "commondatastorage.googleapis.com"]
# First path segments of the JSON API rather than a bucket name
GCS_API_PATHS = ["download", "upload", "storage", "batch"]
# Names this module tries, see https://cloud.google.com/storage/docs/buckets#naming
BUCKET_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{1,61}[a-z0-9]$")


class sfp_googleobjectstorage(SpiderFootPlugin):

    meta = {
        'name': "Google Object Storage Finder",
        'summary': "Search for potential Google Object Storage buckets associated with the target and attempt to list their contents.",
        'flags': [],
        'useCases': ["Footprint", "Passive"],
        'categories': ["Crawling and Scanning"],
        'dataSource': {
            'website': "https://cloud.google.com/storage",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://cloud.google.com/storage/docs/request-endpoints",
                "https://cloud.google.com/storage/docs/xml-api/get-bucket-list",
                "https://cloud.google.com/storage/docs/buckets#naming"
            ],
            'favIcon': 'https://www.gstatic.com/cgc/supercloud_favicon.ico',
            'logo': 'https://www.gstatic.com/cgc/google-cloud-logo-fullcolor.svg',
            'description': "Object storage for companies of all sizes."
            "Secure, durable, and with low latency. Store any amount of data."
            "Retrieve it as often as you'd like."
        }
    }

    # Default options
    opts = {
        "suffixes": "test,dev,web,beta,bucket,space,files,content,data,prod,staging,production,stage,app,media,development,-test,-dev,-web,-beta,-bucket,-space,-files,-content,-data,-prod,-staging,-production,-stage,-app,-media,-development",
        "_maxthreads": 20
    }

    # Option descriptions
    optdescs = {
        "suffixes": "List of suffixes to append to domains tried as bucket names",
        "_maxthreads": "Maximum threads"
    }

    results = None
    gosresults = dict()
    lock = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.gosresults = dict()
        self.results = self.tempStorage()
        self.lock = threading.Lock()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["DOMAIN_NAME", "LINKED_URL_EXTERNAL"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["CLOUD_STORAGE_BUCKET", "CLOUD_STORAGE_BUCKET_OPEN"]

    def parseListing(self, res):
        """Interpret an anonymous XML API GET of a bucket root.

        Returns:
            int: number of objects listed, 0 for a bucket that exists but
            cannot be listed, or None when there is no such bucket.
        """
        if not res or not res.get('content'):
            return None

        content = res['content']
        code = res.get('code')

        if code == "200":
            if "<ListBucketResult" in content:
                return content.count("<Key>")
            return 0

        # Private bucket: "Anonymous caller does not have storage.objects.list access"
        if code == "403" and "AccessDenied" in content:
            return 0

        if "NoSuchBucket" in content:
            self.debug(f"Not a valid bucket: {res.get('realurl')}")

        return None

    def checkSite(self, url):
        res = self.sf.fetchUrl(url, timeout=10, useragent="SpiderFoot", noLog=True)

        count = self.parseListing(res)
        if count is None:
            return

        with self.lock:
            self.gosresults[url] = count

    def threadSites(self, siteList):
        self.gosresults = dict()
        threads = list()

        for site in siteList:
            if self.checkForStop():
                return None

            self.info("Spawning thread to check bucket: " + site)
            t = threading.Thread(name=f"thread_sfp_googleobjectstorage_{len(threads)}",
                                 target=self.checkSite, args=(site,))
            t.start()
            threads.append(t)

        # Block until all threads are finished
        for t in threads:
            t.join()

        # Return once the scanning has completed
        with self.lock:
            return dict(self.gosresults)

    def batchSites(self, sites):
        """Check the candidate bucket URLs in batches of _maxthreads.

        Returns:
            dict: bucket URL -> number of objects listed (0 if not listable)
        """
        res = dict()
        size = max(1, int(self.opts['_maxthreads']))

        for i in range(0, len(sites), size):
            data = self.threadSites(sites[i:i + size])
            if data is None:
                break
            res.update(data)

        return res

    def linkedBucket(self, url):
        """Find the bucket a Google Cloud Storage URL points at.

        Returns:
            tuple: (bucket as reported, URL listing the bucket) or None
        """
        host = self.sf.urlFQDN(url)
        if not host:
            return None

        if host.endswith(".storage.googleapis.com"):
            name = host[:-len(".storage.googleapis.com")]
            # The certificate is a single-label wildcard, so dotted bucket
            # names (www.example.com) are listed path style instead.
            if '.' in name:
                return host, f"https://storage.googleapis.com/{name}"
            return host, f"https://{host}"

        if host in GCS_PATH_HOSTS:
            name = urllib.parse.urlparse(url).path.lstrip('/').split('/')[0]
            if not name or name in GCS_API_PATHS:
                return None
            return f"{host}/{name}", f"https://storage.googleapis.com/{name}"

        return None

    def candidateNames(self, domain):
        targets = [domain.replace('.', '')]
        kw = self.sf.domainKeyword(domain, self.opts['_internettlds'])
        if kw:
            targets.append(kw)

        names = list()
        for t in targets:
            for s in [''] + self.opts['suffixes'].split(','):
                name = (t + s.strip()).lower()
                if name in names or not BUCKET_NAME.match(name):
                    continue
                # Reserved by Google
                if name.startswith("goog") or "google" in name:
                    continue
                names.append(name)

        return names

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventName == "LINKED_URL_EXTERNAL":
            linked = self.linkedBucket(eventData)
            if not linked:
                return

            bucket, listUrl = linked
            if f"bucket:{bucket}" in self.results:
                return
            self.results[f"bucket:{bucket}"] = True

            evt = SpiderFootEvent("CLOUD_STORAGE_BUCKET", bucket, self.__name__, event)
            self.notifyListeners(evt)

            res = self.sf.fetchUrl(listUrl, timeout=10, useragent="SpiderFoot", noLog=True)
            count = self.parseListing(res)
            if count:
                evt = SpiderFootEvent("CLOUD_STORAGE_BUCKET_OPEN", f"{bucket}: {count} files found.",
                                      self.__name__, evt)
                self.notifyListeners(evt)
            return

        urls = [f"https://{name}.storage.googleapis.com" for name in self.candidateNames(eventData)]

        if self.checkForStop():
            return

        # Batch the scans
        found = self.batchSites(urls)
        for url in urls:
            if url not in found:
                continue

            evt = SpiderFootEvent("CLOUD_STORAGE_BUCKET", url, self.__name__, event)
            self.notifyListeners(evt)

            if found[url] > 0:
                bucketname = url.replace("https://", "")
                evt = SpiderFootEvent("CLOUD_STORAGE_BUCKET_OPEN", f"{bucketname}: {found[url]} files found.",
                                      self.__name__, evt)
                self.notifyListeners(evt)

# End of sfp_googleobjectstorage class
