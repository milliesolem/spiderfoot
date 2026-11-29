# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_digitaloceanspace
# Purpose:      SpiderFoot plug-in for identifying potential Digital Ocean spaces
#               related to the target.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     16/06/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
import threading
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

# Virtual-hosted style origin and CDN hosts: <space>.<region>[.cdn].digitaloceanspaces.com
SPACE_VHOST = re.compile(r"^(?P<bucket>[a-z0-9][a-z0-9.-]*[a-z0-9])\.(?P<region>[a-z]+[0-9])(?:\.cdn)?\.digitaloceanspaces\.com$")
# Path style: <region>.digitaloceanspaces.com/<space>
SPACE_PATH = re.compile(r"^(?P<region>[a-z]+[0-9])\.digitaloceanspaces\.com$")
# Names this module tries, see https://docs.digitalocean.com/products/spaces/details/limits/
BUCKET_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")


class sfp_digitaloceanspace(SpiderFootPlugin):

    meta = {
        'name': "Digital Ocean Space Finder",
        'summary': "Search for potential Digital Ocean Spaces associated with the target and attempt to list their contents.",
        'flags': [],
        'useCases': ["Footprint", "Passive"],
        'categories': ["Crawling and Scanning"],
        'dataSource': {
            'website': "https://www.digitalocean.com/products/spaces",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://docs.digitalocean.com/products/spaces/details/availability/",
                "https://docs.digitalocean.com/reference/api/spaces/"
            ],
            'favIcon': 'https://www.google.com/s2/favicons?domain=https://www.digitalocean.com',
            'logo': 'https://www.google.com/s2/favicons?domain=https://www.digitalocean.com',
            'description': "Store and deliver vast amounts of content."
            "S3-compatible object storage with a built-in CDN that makes scaling easy, reliable, and affordable."
        }
    }

    # Default options
    opts = {
        "endpoints": "nyc3.digitaloceanspaces.com,ams3.digitaloceanspaces.com,sfo2.digitaloceanspaces.com,sfo3.digitaloceanspaces.com,sgp1.digitaloceanspaces.com,lon1.digitaloceanspaces.com,fra1.digitaloceanspaces.com,tor1.digitaloceanspaces.com,blr1.digitaloceanspaces.com,syd1.digitaloceanspaces.com,atl1.digitaloceanspaces.com,ric1.digitaloceanspaces.com,mkc1.digitaloceanspaces.com",
        "suffixes": "test,dev,web,beta,bucket,space,files,content,data,prod,staging,production,stage,app,media,development,-test,-dev,-web,-beta,-bucket,-space,-files,-content,-data,-prod,-staging,-production,-stage,-app,-media,-development",
        "_maxthreads": 20
    }

    # Option descriptions
    optdescs = {
        "endpoints": "Different Digital Ocean locations to check where spaces may exist, as per https://docs.digitalocean.com/products/spaces/details/availability/",
        "suffixes": "List of suffixes to append to domains tried as space names",
        "_maxthreads": "Maximum threads"
    }

    results = None
    s3results = dict()
    lock = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.s3results = dict()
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
        """Interpret an anonymous GET of a space root.

        Returns:
            int: number of keys listed, 0 for a space that exists but cannot
            be listed, or None when there is no such space.
        """
        if not res or not res.get('content'):
            return None

        content = res['content']
        code = res.get('code')

        if code == "200":
            if "<ListBucketResult" in content:
                return content.count("<Key>")
            return 0

        # Private space
        if code == "403" and "AccessDenied" in content:
            return 0

        if code in ["301", "302"] and "NoSuchBucket" not in content:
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
            self.s3results[url] = count

    def threadSites(self, siteList):
        self.s3results = dict()
        threads = list()

        for site in siteList:
            if self.checkForStop():
                return None

            self.info("Spawning thread to check bucket: " + site)
            t = threading.Thread(name=f"thread_sfp_digitaloceanspaces_{len(threads)}",
                                 target=self.checkSite, args=(site,))
            t.start()
            threads.append(t)

        # Block until all threads are finished
        for t in threads:
            t.join()

        # Return once the scanning has completed
        with self.lock:
            return dict(self.s3results)

    def batchSites(self, sites):
        """Check the candidate space URLs in batches of _maxthreads.

        Returns:
            dict: space URL -> number of keys listed (0 if not listable)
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
        """Find the space a Spaces URL points at.

        Returns:
            tuple: (space as reported, URL listing the space) or None
        """
        host = self.sf.urlFQDN(url)
        if not host:
            return None

        m = SPACE_PATH.match(host)
        if m:
            name = urllib.parse.urlparse(url).path.lstrip('/').split('/')[0]
            if not name:
                return None
            bucket = f"{host}/{name}"
            return bucket, f"https://{bucket}"

        m = SPACE_VHOST.match(host)
        if not m:
            return None

        # List through the origin, also for CDN hostnames
        return host, f"https://{m.group('bucket')}.{m.group('region')}.digitaloceanspaces.com"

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

        urls = list()
        for name in self.candidateNames(eventData):
            for e in self.opts['endpoints'].split(','):
                e = e.strip()
                if not e:
                    continue
                urls.append(f"https://{name}.{e}")

        if self.checkForStop():
            return

        # Batch the scans. Space names are unique per region, so every
        # region that answers is its own space.
        found = self.batchSites(urls)
        for url in urls:
            if url not in found:
                continue

            evt = SpiderFootEvent("CLOUD_STORAGE_BUCKET", url, self.__name__, event)
            self.notifyListeners(evt)

            if found[url] > 0:
                evt = SpiderFootEvent("CLOUD_STORAGE_BUCKET_OPEN", f"{url}: {found[url]} files found.",
                                      self.__name__, evt)
                self.notifyListeners(evt)


# End of sfp_digitaloceanspace class
