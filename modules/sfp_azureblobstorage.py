# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_azureblobstorage
# Purpose:      SpiderFoot plug-in for identifying potential Azure blobs related
#               to the target.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     14/07/2019
# Copyright:   (c) Steve Micallef 2019
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
import threading
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

# Storage account names are 3-24 lowercase letters and digits; anything else
# can never resolve, see
# https://learn.microsoft.com/en-us/azure/storage/common/storage-account-overview#storage-account-name
ACCOUNT_NAME = re.compile(r"^[a-z0-9]{3,24}$")
# Container names, plus the special $root and $web containers, see
# https://learn.microsoft.com/en-us/rest/api/storageservices/naming-and-referencing-containers--blobs--and-metadata
CONTAINER_NAME = re.compile(r"^(?:\$root|\$web|[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){2,62})$")
# Anonymous List Blobs needs an explicit service version
MS_VERSION = "2021-08-06"


class sfp_azureblobstorage(SpiderFootPlugin):

    meta = {
        'name': "Azure Blob Finder",
        'summary': "Search for potential Azure blobs associated with the target and attempt to list their contents.",
        'flags': [],
        'useCases': ["Footprint", "Passive"],
        'categories': ["Crawling and Scanning"],
        'dataSource': {
            'website': "https://azure.microsoft.com/en-us/products/storage/blobs/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://learn.microsoft.com/en-us/rest/api/storageservices/list-blobs",
                "https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-configure"
            ],
            'favIcon': 'https://azure.microsoft.com/favicon.ico',
            'logo': 'https://azure.microsoft.com/favicon.ico',
            'description': "Massively scalable and secure object storage for cloud-native workloads,"
            "archives, data lakes, high-performance computing and machine learning."
        }
    }

    # Default options
    opts = {
        "suffixes": "test,dev,web,beta,bucket,space,files,content,data,prod,staging,production,stage,app,media,development,-test,-dev,-web,-beta,-bucket,-space,-files,-content,-data,-prod,-staging,-production,-stage,-app,-media,-development",
        "_maxthreads": 20
    }

    # Option descriptions
    optdescs = {
        "suffixes": "List of suffixes to append to domains tried as blob storage names",
        "_maxthreads": "Maximum threads"
    }

    results = None
    s3results = None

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

    def checkSite(self, url):
        # Unknown account names do not resolve. Resolve first: fetchUrl logs
        # every failed connection as an error, and nearly every candidate
        # name is a miss.
        host = self.sf.urlFQDN(url)
        if not self.sf.resolveHost(host) and not self.sf.resolveHost6(host):
            return

        # Any answer from the blob service (typically 400
        # InvalidQueryParameterValue for the account root) means the account
        # exists. Answers from anything else (a resolver that rewrites
        # NXDOMAIN, a proxy error page) do not count.
        res = self.sf.fetchUrl(url, timeout=10, useragent="SpiderFoot", noLog=True)
        if not res or not res['code']:
            return

        headers = res.get('headers') or dict()
        if 'x-ms-request-id' not in headers and '<Error>' not in (res.get('content') or ''):
            self.debug(f"Not an Azure blob service answer: {url}")
            return

        with self.lock:
            self.s3results[url] = True

    def threadSites(self, siteList):
        self.s3results = dict()
        threads = list()

        for site in siteList:
            if self.checkForStop():
                return None

            self.info("Spawning thread to check bucket: " + site)
            t = threading.Thread(name=f"thread_sfp_azureblobstorages_{len(threads)}",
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
        res = dict()
        size = max(1, int(self.opts['_maxthreads']))

        for i in range(0, len(sites), size):
            data = self.threadSites(sites[i:i + size])
            if data is None:
                break
            res.update(data)

        return [site for site in sites if res.get(site)]

    def listContainer(self, account, container):
        """List an anonymously readable container.

        Returns:
            int: number of blobs listed, or None if the container cannot be listed.
        """
        res = self.sf.fetchUrl(
            f"https://{account}/{container}?restype=container&comp=list",
            timeout=10,
            useragent="SpiderFoot",
            headers={'x-ms-version': MS_VERSION},
            noLog=True
        )

        if not res or res['code'] != "200" or not res['content']:
            return None

        if "<EnumerationResults" not in res['content']:
            return None

        return res['content'].count("<Blob>")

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
            b = self.sf.urlFQDN(eventData)
            if not b or not b.endswith(".blob.core.windows.net"):
                return

            if f"account:{b}" not in self.results:
                self.results[f"account:{b}"] = True
                evt = SpiderFootEvent("CLOUD_STORAGE_BUCKET", b, self.__name__, event)
                self.notifyListeners(evt)
                self.results[f"account:{b}"] = evt

            container = urllib.parse.urlparse(eventData).path.lstrip('/').split('/')[0].lower()
            if not CONTAINER_NAME.match(container):
                return

            if f"container:{b}/{container}" in self.results:
                return
            self.results[f"container:{b}/{container}"] = True

            count = self.listContainer(b, container)
            if count:
                evt = SpiderFootEvent("CLOUD_STORAGE_BUCKET_OPEN", f"{b}/{container}: {count} files found.",
                                      self.__name__, self.results[f"account:{b}"])
                self.notifyListeners(evt)
            return

        targets = [eventData.replace('.', '')]
        kw = self.sf.domainKeyword(eventData, self.opts['_internettlds'])
        if kw:
            targets.append(kw)

        urls = list()
        for t in targets:
            suffixes = [''] + self.opts['suffixes'].split(',')
            for s in suffixes:
                if self.checkForStop():
                    return

                name = (t + s.strip()).lower()
                if not ACCOUNT_NAME.match(name):
                    continue

                url = "https://" + name + ".blob.core.windows.net"
                if url not in urls:
                    urls.append(url)

        # Batch the scans
        ret = self.batchSites(urls)
        for b in ret:
            evt = SpiderFootEvent("CLOUD_STORAGE_BUCKET", b, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_azureblobstorage class
