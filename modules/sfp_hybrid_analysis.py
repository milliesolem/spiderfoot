# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_hybrid_analysis
# Purpose:     Search Hybrid Analysis for domains and URLs related to the target.
#
# Authors:     <bcoles@gmail.com>
#
# Created:     2020-08-09
# Copyright:   (c) bcoles 2020
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_hybrid_analysis(SpiderFootPlugin):

    meta = {
        'name': "Hybrid Analysis",
        'summary': "Search Hybrid Analysis for domains and URLs related to the target.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://hybrid-analysis.com",
            'model': "FREE_AUTH_UNLIMITED",
            'references': [
                "https://hybrid-analysis.com/knowledge-base",
                "https://hybrid-analysis.com/docs/api/v2"
            ],
            'apiKeyInstructions': [
                "Visit https://hybrid-analysis.com/signup",
                "Register a free account",
                "Navigate to https://hybrid-analysis.com/my-account?tab=%23api-key-tab",
                "Create an API Key (keys made for the retired API v1 must be regenerated)",
                "The API key is listed under 'API Key'"
            ],
            'favIcon': "https://hybrid-analysis.com/favicon.ico",
            'logo': "https://hybrid-analysis.com/img/logo.svg",
            'description': "A free malware analysis service for the community. "
            "Using this service you can submit files for in-depth static and dynamic analysis.",
        }
    }

    # Default options
    opts = {
        "api_key": "",
        "verify": True,
        "delay": 1,
        "max_reports": 50
    }

    # Option descriptions
    optdescs = {
        "api_key": "Hybrid Analysis API key.",
        "verify": "Verify identified domains still resolve to the associated specified IP address.",
        "delay": "Delay between requests, in seconds.",
        "max_reports": "Maximum number of sample reports to retrieve per IP address or domain."
    }

    # The www. host answers with a 301 to the apex domain, which turns POSTs into GETs.
    API_URL = "https://hybrid-analysis.com/api/v2"

    results = None
    reported = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.reported = self.tempStorage()
        self.errorState = False

        for opt in userOpts.keys():
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["IP_ADDRESS", "DOMAIN_NAME"]

    def producedEvents(self):
        return ["RAW_RIR_DATA", "INTERNET_NAME", "INTERNET_NAME_UNRESOLVED", "LINKED_URL_INTERNAL"]

    def headers(self):
        return {
            "Accept": "application/json",
            'api-key': self.opts['api_key']
        }

    def querySearchTerms(self, term, qry):
        """Search sample reports by a Falcon Sandbox search term.

        Args:
            term (str): "domain" or "host"
            qry (str): value to search for

        Returns:
            dict: API response as JSON
        """
        params = {
            term: qry.encode('raw_unicode_escape').decode("ascii", errors='replace')
        }

        res = self.sf.fetchUrl(
            f"{self.API_URL}/search/terms",
            headers=self.headers(),
            timeout=15,
            useragent="Falcon Sandbox",
            postData=params
        )

        time.sleep(self.opts['delay'])

        return self.parseApiResponse(res)

    def queryDomain(self, qry):
        """Query a domain

        Args:
            qry (str): domain

        Returns:
            dict: API response as JSON
        """
        return self.querySearchTerms("domain", qry)

    def queryHost(self, qry):
        """Query a host

        Args:
            qry (str): host

        Returns:
            dict: API response as JSON
        """
        return self.querySearchTerms("host", qry)

    def queryReportSummary(self, report_id):
        """Retrieve the summary of a sample report.

        Replaces POST /search/hash, which Hybrid Analysis deprecated.

        Args:
            report_id (str): report ID, either a job ID or "sha256:environment_id"

        Returns:
            dict: API response as JSON
        """
        res = self.sf.fetchUrl(
            f"{self.API_URL}/report/{urllib.parse.quote(report_id, safe=':')}/summary",
            headers=self.headers(),
            timeout=15,
            useragent="Falcon Sandbox"
        )

        time.sleep(self.opts['delay'])

        return self.parseApiResponse(res)

    @staticmethod
    def searchResults(data):
        """Collect the SampleSearch records of a /search/terms reply.

        The service answers with one SampleTermsSearch object
        ({search_terms, count, result[]}), while the published OpenAPI
        (v2.38.0) declares an array of them, so accept both.

        Args:
            data: decoded /search/terms reply

        Returns:
            list: SampleSearch dicts
        """
        envelopes = data if isinstance(data, list) else [data]
        results = list()
        for envelope in envelopes:
            if not isinstance(envelope, dict):
                continue
            for result in envelope.get('result') or []:
                if isinstance(result, dict):
                    results.append(result)
        return results

    def parseApiResponse(self, res: dict):
        """Parse HTTP response from API

        Args:
            res (dict): HTTP response from SpiderFoot.fetchUrl()

        Returns:
            dict: API response as JSON
        """
        if not res:
            self.error("No response from Hybrid Analysis.")
            return None

        if res['code'] == '400':
            self.error("Failed to retrieve content from Hybrid Analysis: Invalid request")
            self.debug(f"API response: {res['content']}")
            return None

        # Unknown report IDs, container files without a summary (410 SampleGone),
        # or reports that are not finished yet.
        if res['code'] in ['404', '410', '425']:
            self.debug(f"Hybrid Analysis returned HTTP {res['code']}: {res['content']}")
            return None

        # Future proofing - Hybrid Analysis does not implement rate limiting
        if res['code'] == '429':
            self.error("Failed to retrieve content from Hybrid Analysis: rate limit exceeded")
            self.errorState = True
            return None

        # Catch all non-200 status codes, and presume something went wrong
        if res['code'] != '200':
            message = ''
            try:
                message = json.loads(res['content']).get('message', '')
            except Exception:
                pass
            self.error(f"Failed to retrieve content from Hybrid Analysis: Unexpected response status {res['code']} {message}")
            self.errorState = True
            return None

        if res['content'] is None:
            return None

        try:
            return json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")

        return None

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts['api_key'] == "":
            self.error(f"You enabled {self.__class__.__name__} but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        if eventName == "IP_ADDRESS":
            data = self.queryHost(eventData)
        elif eventName == "DOMAIN_NAME":
            data = self.queryDomain(eventData)
        else:
            return

        results = self.searchResults(data)

        if not results:
            self.debug(f"No information found for {eventData}")
            return

        # One report per sample is enough to learn its domains and submission URLs.
        report_ids = []
        hashes = []
        for result in results:
            if not isinstance(result, dict):
                continue

            file_hash = result.get('sha256')
            if not file_hash or file_hash in hashes:
                continue

            if result.get('job_id'):
                report_id = str(result['job_id'])
            elif result.get('environment_id') is not None:
                report_id = f"{file_hash}:{result['environment_id']}"
            else:
                continue

            hashes.append(file_hash)
            report_ids.append(report_id)

        if not report_ids:
            return

        self.info(f"Found {len(report_ids)} results for {eventData}")

        evt = SpiderFootEvent('RAW_RIR_DATA', json.dumps(data), self.__name__, event)
        self.notifyListeners(evt)

        urls = []
        domains = []

        for report_id in report_ids[:int(self.opts['max_reports'])]:
            if self.checkForStop():
                return

            if self.errorState:
                break

            report = self.queryReportSummary(report_id)

            if not isinstance(report, dict):
                self.debug(f"No information found for report {report_id}")
                continue

            evt = SpiderFootEvent('RAW_RIR_DATA', json.dumps(report), self.__name__, event)
            self.notifyListeners(evt)

            for r in report.get('domains') or []:
                if isinstance(r, str):
                    domains.append(r.lower())

            for submission in report.get('submissions') or []:
                if not isinstance(submission, dict):
                    continue
                url = submission.get('url')
                if url:
                    urls.append(url)

        for url in sorted(set(urls)):
            host = self.sf.urlFQDN(url.lower())

            if not self.getTarget().matches(host, includeChildren=True, includeParents=True):
                continue

            domains.append(host)

            evt = SpiderFootEvent('LINKED_URL_INTERNAL', url, self.__name__, event)
            self.notifyListeners(evt)

        for domain in sorted(set(domains)):
            if self.checkForStop():
                return

            if domain in self.results or domain in self.reported:
                continue

            if not self.getTarget().matches(domain, includeChildren=True, includeParents=True):
                continue

            self.reported[domain] = True

            if self.opts['verify'] and not self.sf.resolveHost(domain) and not self.sf.resolveHost6(domain):
                self.debug(f"Host {domain} could not be resolved")
                evt = SpiderFootEvent("INTERNET_NAME_UNRESOLVED", domain, self.__name__, event)
                self.notifyListeners(evt)
            else:
                evt = SpiderFootEvent("INTERNET_NAME", domain, self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_hybrid_analysis class
