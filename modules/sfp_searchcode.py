# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_searchcode
# Purpose:     Search public code repositories found during a scan with
#              searchcode for mentions of the target's domain names.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2021-07-06
# Copyright:   (c) bcoles 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import time

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_searchcode(SpiderFootPlugin):

    meta = {
        'name': "searchcode",
        'summary': "Search public code repositories found during the scan for e-mail addresses, "
        "links and hostnames of the target, using searchcode's per-repository code search.",
        'flags': [],
        'useCases': ["Investigate", "Footprint", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://searchcode.com/llms-full.txt",
                "https://searchcode.com/openapi.json",
                "https://boyter.org/posts/searchcode-is-being-rebooted/",
            ],
            'website': "https://searchcode.com/",
            'logo': "https://searchcode.com/favicon.ico",
            'description': "searchcode reads any public git repository on demand: full-text code search, "
            "file retrieval and code analysis, one repository per call. "
            "The original global code index and its /api/codesearch_I/ endpoint were retired in 2025."
        }
    }

    opts = {
        'max_pages': 3,
        'dns_resolve': True,
    }

    optdescs = {
        'max_pages': "Maximum number of pages of results (up to 100 matching files each) to fetch per repository and search term.",
        'dns_resolve': "DNS resolve each identified domain.",
    }

    results = None
    errorState = False

    # Files per code_search page (the API rejects values above 100).
    maxResults = 100

    # searchcode errors that only concern the repository at hand.
    repoErrors = [
        'repo_not_found', 'repo_private', 'repo_too_large', 'repo_empty', 'repo_unreadable',
        'clone_timeout', 'clone_queue_full', 'upstream_unavailable', 'tool_timeout',
    ]

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            'PUBLIC_CODE_REPO'
        ]

    def producedEvents(self):
        return [
            'EMAILADDR',
            'EMAILADDR_GENERIC',
            'LINKED_URL_INTERNAL',
            'INTERNET_NAME',
            'INTERNET_NAME_UNRESOLVED',
            'RAW_RIR_DATA',
        ]

    @staticmethod
    def repoUrl(data):
        """Return the repository URL in a PUBLIC_CODE_REPO event, or None."""
        m = re.search(r'https?://(?:www\.)?(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)', data)
        if not m:
            return None

        repo = re.sub(r'\.git$', '', m.group(3))
        if not repo:
            return None

        return f"https://{m.group(1)}/{m.group(2)}/{repo}"

    def query(self, repo, qry, offset=0):
        payload = {
            'repository': repo,
            'query': f'"{qry}"',
            'snippet_mode': "grep",
            'context_lines': 0,
            'max_results': self.maxResults,
            'max_matches_per_file': 50,
            'offset': offset,
        }

        res = self.sf.fetchUrl(
            "https://api.searchcode.com/api/v1/code_search?client=spiderfoot",
            postData=json.dumps(payload),
            headers={'Content-Type': "application/json", 'Accept': "application/json"},
            useragent=self.opts['_useragent'],
            timeout=max(int(self.opts['_fetchtimeout']), 60)
        )

        time.sleep(2)

        if res['content'] is None:
            self.error(f"No reply from searchcode for {repo}")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response from searchcode: {e}")
            return None

        if not isinstance(data, dict):
            return None

        error = data.get('error')
        if error or res['code'] != '200':
            code = error.get('code') if isinstance(error, dict) else None
            message = error.get('message') if isinstance(error, dict) else res['code']

            if res['code'] == "429" or code == "rate_limited":
                self.error("You are being rate-limited by searchcode.")
                self.errorState = True
                return None

            if code in self.repoErrors:
                self.info(f"searchcode could not search {repo}: {code} ({message})")
                return None

            self.error(f"Unexpected reply from searchcode: {res['code']} {message}")
            return None

        return data

    @staticmethod
    def matchLines(result):
        """Matching lines of one file result (live shape: matches[].content; documented shape: snippet)."""
        lines = list()
        for match in result.get('matches') or []:
            if match.get('content'):
                lines.append(match['content'])
        if result.get('snippet'):
            lines.append(result['snippet'])
        return lines

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        repo = self.repoUrl(eventData)
        if not repo:
            self.debug(f"No supported repository URL in {eventData}")
            return

        if repo.lower() in self.results:
            self.debug(f"Skipping {repo}, already checked.")
            return

        self.results[repo.lower()] = True

        # Domains (and e-mail addresses) that identify the target.
        terms = [n for n in self.getTarget().getNames() if "." in n]

        hosts = list()

        for term in terms:
            offset = 0
            for _ in range(int(self.opts['max_pages'])):
                if self.checkForStop():
                    return

                data = self.query(repo, term, offset)
                if not data:
                    break

                results = data.get('results') or []

                for result in results:
                    path = result.get('file') or result.get('path')
                    lines = self.matchLines(result)
                    if not path or not lines:
                        continue

                    evt = SpiderFootEvent('RAW_RIR_DATA', json.dumps(dict(result, repository=repo)), self.__name__, event)
                    self.notifyListeners(evt)

                    text = "\n".join(lines)

                    for email in SpiderFootHelpers.extractEmailsFromText(text):
                        email = email.lower()
                        if email in self.results:
                            continue

                        mail_domain = email.split('@')[1]
                        if not self.getTarget().matches(mail_domain):
                            self.debug(f"Skipped email address: {email}")
                            continue

                        self.info(f"Found e-mail address: {email}")

                        evt_type = "EMAILADDR"
                        if email.split("@")[0] in self.opts['_genericusers'].split(","):
                            evt_type = "EMAILADDR_GENERIC"
                        evt = SpiderFootEvent(evt_type, email, self.__name__, event)
                        self.notifyListeners(evt)
                        self.results[email] = True

                    for link in SpiderFootHelpers.extractUrlsFromText(text):
                        if link in self.results:
                            continue

                        host = self.sf.urlFQDN(link)

                        if not self.getTarget().matches(host, includeChildren=True, includeParents=True):
                            self.debug(f"Skipped unrelated URL: {link}")
                            continue

                        self.debug(f"Found a URL: {link}")
                        evt = SpiderFootEvent('LINKED_URL_INTERNAL', link, self.__name__, event)
                        self.notifyListeners(evt)
                        self.results[link] = True

                        if host not in hosts:
                            hosts.append(host)

                # has_more compares the files returned so far with the total number of
                # matching lines, so it stays true on a short (last) page; a page with
                # fewer than max_results files is the last one.
                if not data.get('has_more') or len(results) < self.maxResults:
                    break

                offset += len(results)

        for host in hosts:
            if host in self.results:
                continue

            self.results[host] = True

            if self.opts['dns_resolve'] and not self.sf.resolveHost(host) and not self.sf.resolveHost6(host):
                self.debug(f"Host {host} could not be resolved")
                evt = SpiderFootEvent("INTERNET_NAME_UNRESOLVED", host, self.__name__, event)
                self.notifyListeners(evt)
            else:
                evt = SpiderFootEvent("INTERNET_NAME", host, self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_searchcode class
