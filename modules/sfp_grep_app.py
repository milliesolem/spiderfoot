# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_grep_app
# Purpose:     Searches grep.app for domains, URLs and emails related to the
#              specified domain.
#
# Author:      <bcoles[at]gmail[.]com>
#
# Created:     2020-04-12
# Copyright:   (c) bcoles 2020
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import time

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_grep_app(SpiderFootPlugin):

    meta = {
        'name': "grep.app",
        'summary': "Search grep.app for links and emails related to the specified domain.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://grep.app/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://vercel.com/blog/grep-a-million-github-repositories-via-mcp",
                "https://vercel.com/blog/vercel-acquires-grep",
            ],
            'favIcon': "https://grep.app/favicon-16x16.png",
            'logo': "https://grep.app/apple-touch-icon.png",
            'description': "grep.app, now part of Vercel, searches code from over a million public repositories on GitHub.\n"
            "It searches for the exact string you enter, including any punctuation or other characters.\n"
            "Its public search is served through the Model Context Protocol endpoint https://mcp.grep.app.",
        }
    }

    # Default options
    opts = {
        'dns_resolve': True,
    }

    # Option descriptions
    optdescs = {
        'dns_resolve': "DNS resolve each identified domain."
    }

    results = None
    errorState = False

    # The www.grep.app /api/search endpoint now sits behind a Vercel bot
    # challenge (HTTP 429, x-vercel-mitigated: challenge); the same search is
    # offered as the searchGitHub tool of a stateless MCP server.
    endpoint = "https://mcp.grep.app"

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["DOMAIN_NAME"]

    def producedEvents(self):
        return ["EMAILADDR", "EMAILADDR_GENERIC", "DOMAIN_NAME",
                "INTERNET_NAME", "RAW_RIR_DATA",
                "INTERNET_NAME_UNRESOLVED", "LINKED_URL_INTERNAL"]

    @staticmethod
    def parseRpcReply(content):
        """Return the JSON-RPC message from a JSON or text/event-stream reply."""
        content = content.strip()
        if content.startswith("{"):
            return json.loads(content)

        data = [line[5:].strip() for line in content.splitlines() if line.startswith("data:")]
        for chunk in data:
            message = json.loads(chunk)
            if "result" in message or "error" in message:
                return message

        return None

    @staticmethod
    def parseHit(text):
        """Split one searchGitHub result block into repo, path, url and code snippets."""
        hit = dict()
        for field in ["Repository", "Path", "URL"]:
            m = re.search(rf"^{field}: (.+)$", text, re.MULTILINE)
            hit[field.lower()] = m.group(1).strip() if m else None

        if "Snippets:" in text:
            hit['snippets'] = text.split("Snippets:", 1)[1]
        else:
            hit['snippets'] = ""

        return hit

    def query(self, qry):
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "searchGitHub",
                "arguments": {"query": qry}
            }
        }

        res = self.sf.fetchUrl(
            self.endpoint,
            postData=json.dumps(payload),
            headers={
                'Content-Type': "application/json",
                'Accept': "application/json, text/event-stream",
            },
            useragent=self.opts['_useragent'],
            timeout=self.opts['_fetchtimeout']
        )

        time.sleep(1)

        if res['code'] == "429":
            self.error("You are being rate-limited by grep.app")
            self.errorState = True
            return None

        if res['code'] != "200":
            self.error(f"Unexpected reply from grep.app: {res['code']}")
            return None

        if not res['content']:
            return None

        try:
            message = self.parseRpcReply(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not message:
            return None

        if message.get('error'):
            self.error(f"grep.app returned an error: {message['error'].get('message')}")
            return None

        result = message.get('result') or {}
        if result.get('isError'):
            self.debug(f"grep.app search failed for {qry}")
            return None

        hits = list()
        for block in result.get('content') or []:
            if block.get('type') != 'text' or not block.get('text'):
                continue
            if not block['text'].startswith("Repository: "):
                # e.g. "No results found for your query."
                self.debug(f"grep.app: {block['text'][:100]}")
                continue
            hits.append(block['text'])

        return hits

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if srcModuleName == 'sfp_grep_app':
            self.debug("Ignoring " + eventData + ", from self.")
            return

        data = self.query(eventData)

        if not data:
            return

        hosts = list()

        for text in data:
            if self.checkForStop():
                return

            evt = SpiderFootEvent("RAW_RIR_DATA", text, self.__name__, event)
            self.notifyListeners(evt)

            snippet = self.parseHit(text)['snippets']
            if not snippet:
                continue

            for link in SpiderFootHelpers.extractUrlsFromText(snippet):
                if link in self.results:
                    continue

                host = self.sf.urlFQDN(link)

                if not self.getTarget().matches(host, includeChildren=True, includeParents=True):
                    self.debug("Skipped unrelated link: " + link)
                    continue

                if host not in hosts:
                    hosts.append(host)

                self.debug('Found a link: ' + link)
                evt = SpiderFootEvent('LINKED_URL_INTERNAL', link, self.__name__, event)
                self.notifyListeners(evt)
                self.results[link] = True

            for email in SpiderFootHelpers.extractEmailsFromText(snippet):
                if email in self.results:
                    continue

                mail_domain = email.lower().split('@')[1]
                if not self.getTarget().matches(mail_domain, includeChildren=True, includeParents=True):
                    self.debug("Skipped unrelated email address: " + email)
                    continue

                self.info("Found e-mail address: " + email)
                if email.split("@")[0] in self.opts['_genericusers'].split(","):
                    evttype = "EMAILADDR_GENERIC"
                else:
                    evttype = "EMAILADDR"

                evt = SpiderFootEvent(evttype, email, self.__name__, event)
                self.notifyListeners(evt)
                self.results[email] = True

        for host in hosts:
            if self.checkForStop():
                return

            if host in self.results:
                continue

            self.results[host] = True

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

# End of sfp_grep_app class
