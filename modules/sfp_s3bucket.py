# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_s3bucket
# Purpose:      SpiderFoot plug-in for identifying potential S3 buckets related to
#               the target.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     24/07/2016
# Copyright:   (c) Steve Micallef 2016
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
import threading
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

# An S3 service endpoint: s3.amazonaws.com, s3.us-east-1.amazonaws.com,
# s3-us-west-2.amazonaws.com, s3-website-us-east-1.amazonaws.com,
# s3.dualstack.eu-west-1.amazonaws.com, s3.cn-north-1.amazonaws.com.cn, ...
S3_ENDPOINT = r"s3(?:[.-][a-z0-9-]+)*\.amazonaws\.com(?:\.cn)?"
# Virtual-hosted style: <bucket>.<endpoint>
S3_VHOST = re.compile(rf"^(?P<bucket>[a-z0-9][a-z0-9.-]*[a-z0-9])\.{S3_ENDPOINT}$")
# Path style: <endpoint>/<bucket>
S3_PATH = re.compile(rf"^{S3_ENDPOINT}$")
# Names this module tries; dots are never generated, see
# https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html
BUCKET_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")


class sfp_s3bucket(SpiderFootPlugin):

    meta = {
        'name': "Amazon S3 Bucket Finder",
        'summary': "Search for potential Amazon S3 buckets associated with the target and attempt to list their contents.",
        'flags': [],
        'useCases': ["Footprint", "Passive"],
        'categories': ["Crawling and Scanning"],
        'dataSource': {
            'website': "https://aws.amazon.com/s3/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html",
                "https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjects.html",
                "https://docs.aws.amazon.com/general/latest/gr/s3.html"
            ],
            'favIcon': 'https://a0.awsstatic.com/libra-css/images/site/fav/favicon.ico',
            'logo': 'https://a0.awsstatic.com/libra-css/images/site/touch-icon-ipad-144-smile.png',
            'description': "Amazon S3 is cloud object storage with industry-leading scalability, data availability, security, and performance. "
            "S3 is ideal for data lakes, mobile applications, backup and restore, archival, IoT devices, ML, AI, and analytics."
        }
    }

    # Default options
    opts = {
        "endpoints": "s3.amazonaws.com,s3-external-1.amazonaws.com,s3-us-west-1.amazonaws.com,s3-us-west-2.amazonaws.com,s3.ap-south-1.amazonaws.com,s3-ap-south-1.amazonaws.com,s3.ap-northeast-2.amazonaws.com,s3-ap-northeast-2.amazonaws.com,s3-ap-southeast-1.amazonaws.com,s3-ap-southeast-2.amazonaws.com,s3-ap-northeast-1.amazonaws.com,s3.eu-central-1.amazonaws.com,s3-eu-central-1.amazonaws.com,s3-eu-west-1.amazonaws.com,s3-sa-east-1.amazonaws.com",
        "suffixes": "test,dev,web,beta,bucket,space,files,content,data,prod,staging,production,stage,app,media,development,-test,-dev,-web,-beta,-bucket,-space,-files,-content,-data,-prod,-staging,-production,-stage,-app,-media,-development",
        "_maxthreads": 20
    }

    # Option descriptions
    optdescs = {
        "endpoints": "Different S3 endpoints to check where buckets may exist, as per https://docs.aws.amazon.com/general/latest/gr/s3.html",
        "suffixes": "List of suffixes to append to domains tried as bucket names",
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
    def producedEvents(self):
        return ["CLOUD_STORAGE_BUCKET", "CLOUD_STORAGE_BUCKET_OPEN"]

    def parseListing(self, res):
        """Interpret an anonymous GET of a bucket root.

        Returns:
            int: number of keys listed, 0 for a bucket that exists but cannot
            be listed, or None when there is no such bucket.
        """
        if not res or not res.get('content'):
            return None

        content = res['content']
        code = res.get('code')

        if code == "200":
            if "<ListBucketResult" in content:
                return content.count("<Key>")
            return 0

        # Private bucket
        if code == "403" and "AccessDenied" in content:
            return 0

        # The bucket exists, but in another region than the endpoint asked
        if code in ["301", "307"] and ("PermanentRedirect" in content or "TemporaryRedirect" in content):
            return 0

        # The bucket exists in an opt-in region the endpoint does not serve
        if code == "400" and "IllegalLocationConstraintException" in content:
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
            t = threading.Thread(name=f"thread_sfp_s3buckets_{len(threads)}",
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
        """Check the candidate bucket URLs in batches of _maxthreads.

        Returns:
            dict: bucket URL -> number of keys listed (0 if not listable)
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
        """Find the bucket an S3 URL points at.

        Returns:
            tuple: (bucket as reported, URL listing the bucket) or None
        """
        host = self.sf.urlFQDN(url)
        if not host:
            return None

        endpoints = [e.strip().lower() for e in self.opts['endpoints'].split(',')]

        if S3_PATH.match(host) or host in endpoints:
            name = urllib.parse.urlparse(url).path.lstrip('/').split('/')[0]
            if not name:
                # Not a proper bucket path
                return None
            bucket = f"{host}/{name}"
            return bucket, f"https://{bucket}"

        m = S3_VHOST.match(host)
        if not m:
            return None

        # Website endpoints are HTTP only and serve the index page rather
        # than a listing, so list through the global REST endpoint instead.
        if ".s3-website" in host:
            return host, f"https://{m.group('bucket')}.s3.amazonaws.com"

        return host, f"https://{host}"

    def listBucket(self, listUrl):
        """Anonymously list a bucket.

        The *.s3.amazonaws.com certificates are single-label wildcards, so
        virtual-hosted URLs of dotted bucket names (www.example.com.s3...)
        always fail verification; those are fetched without it.

        Returns:
            int: number of keys listed, 0 if the bucket cannot be listed, or None
        """
        host = self.sf.urlFQDN(listUrl)
        m = S3_VHOST.match(host) if host else None
        verify = not (m and '.' in m.group('bucket'))

        res = self.sf.fetchUrl(listUrl, timeout=10, useragent="SpiderFoot", noLog=True, verify=verify)
        return self.parseListing(res)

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

            count = self.listBucket(listUrl)
            if count:
                evt = SpiderFootEvent("CLOUD_STORAGE_BUCKET_OPEN", f"{bucket}: {count} files found.",
                                      self.__name__, evt)
                self.notifyListeners(evt)
            return

        names = self.candidateNames(eventData)

        urls = list()
        bucketOf = dict()
        for name in names:
            for e in self.opts['endpoints'].split(','):
                e = e.strip()
                if not e:
                    continue
                url = f"https://{name}.{e}"
                urls.append(url)
                bucketOf[url] = name

        if self.checkForStop():
            return

        # Batch the scans
        found = self.batchSites(urls)

        # Every endpoint answers for every bucket (other regions with a
        # redirect), so report each bucket once: at the endpoint that listed
        # the most keys, else the first endpoint in the list that answered.
        best = dict()
        for url in urls:
            if url not in found:
                continue
            name = bucketOf[url]
            if name not in best or found[url] > found[best[name]]:
                best[name] = url

        for name in names:
            url = best.get(name)
            if not url:
                continue

            evt = SpiderFootEvent("CLOUD_STORAGE_BUCKET", url, self.__name__, event)
            self.notifyListeners(evt)

            if found[url] > 0:
                bucketname = url.replace("https://", "")
                evt = SpiderFootEvent("CLOUD_STORAGE_BUCKET_OPEN", f"{bucketname}: {found[url]} files found.",
                                      self.__name__, evt)
                self.notifyListeners(evt)


# End of sfp_s3bucket class
