# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_intelx
# Purpose:      Query IntelligenceX (intelx.io) for identified IP addresses,
#               domains, e-mail addresses and phone numbers.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     28/04/2019
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
from datetime import datetime, timezone

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_intelx(SpiderFootPlugin):

    meta = {
        'name': "IntelligenceX",
        'summary': "Obtain information from IntelligenceX about identified IP addresses, domains, e-mail addresses and phone numbers.",
        'flags': ["apikey"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://intelx.io/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://github.com/IntelligenceX/SDK",
                "https://github.com/IntelligenceX/SDK/blob/master/Python/intelx/intelxapi.py",
                "https://blog.intelx.io/2019/01/25/new-developer-tab/"
            ],
            'apiKeyInstructions': [
                "Visit https://intelx.io/",
                "Register a free account",
                "Navigate to https://intelx.io/account?tab=developer",
                "The API key and the API URL to use are listed under 'Your API details'",
                "Free accounts use free.intelx.io, paid accounts 2.intelx.io"
            ],
            'favIcon': "https://cdn.intelx.io/favicon/favicon-32x32.png",
            'logo': "https://intelx.io/assets/img/IntelligenceX.svg",
            'description': "Intelligence X is an independent European technology company founded in 2018 by Peter Kleissner. "
            "Its mission is to develop and maintain the search engine and data archive.\n"
            "The search works with selectors, i.e. specific search terms such as "
            "email addresses, domains, URLs, IPs, CIDRs, Bitcoin addresses, IPFS hashes, etc.\n"
            "It searches in places such as the darknet, document sharing platforms, whois data, public data leaks and others.\n"
            "It keeps a historical data archive of results, "
            "similar to how the Wayback Machine from archive.org stores historical copies of websites.",
        }
    }

    # Default options
    opts = {
        "api_key": "",
        "base_url": "2.intelx.io",
        "checkcohosts": False,
        "checkaffiliates": False,
        'netblocklookup': False,
        'maxnetblock': 24,
        'subnetlookup': False,
        'maxsubnet': 24,
        'maxage': 90
    }

    # Option descriptions
    optdescs = {
        "api_key": "IntelligenceX API key.",
        "base_url": "API host, as provided in your IntelligenceX account settings (free.intelx.io for free accounts, 2.intelx.io for paid ones).",
        "checkcohosts": "Check co-hosted sites?",
        "checkaffiliates": "Check affiliates?",
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible hosts on the same target subdomain/domain?",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'subnetlookup': "Look up all IPs on subnets which your target is a part of?",
        'maxsubnet': "If looking up subnets, the maximum subnet size to look up all the IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'maxage': "Maximum age (in days) of results to be considered valid. 0 = unlimited."
    }

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["IP_ADDRESS", "AFFILIATE_IPADDR", "INTERNET_NAME", "EMAILADDR",
                "CO_HOSTED_SITE", "PHONE_NUMBER", "BITCOIN_ADDRESS"]

    # What events this module produces
    def producedEvents(self):
        return ["LEAKSITE_URL", "DARKNET_MENTION_URL",
                "INTERNET_NAME", "DOMAIN_NAME", "LINKED_URL_INTERNAL",
                "EMAILADDR", "EMAILADDR_GENERIC"]

    def checkResponse(self, res, qry):
        """Check an IntelligenceX HTTP response and decode its JSON body.

        Returns:
            dict: decoded body, or None
        """
        if res['code'] == "401":
            self.error("IntelligenceX rejected the API key, or the key does not belong to the configured base URL.")
            self.errorState = True
            return None

        if res['code'] == "402":
            self.info("IntelligenceX credits expired.")
            self.errorState = True
            return None

        if res['code'] == "429":
            self.error("You are being rate-limited by IntelligenceX.")
            self.errorState = True
            return None

        if res['code'] == "204" or not res['content']:
            self.info(f"No IntelligenceX info found for {qry}")
            return None

        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from IntelligenceX.")
            return None

        try:
            ret = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from IntelligenceX: {e}")
            return None

        if not isinstance(ret, dict):
            return None

        return ret

    def query(self, qry, qtype):
        retdata = list()

        headers = {
            "User-Agent": "SpiderFoot",
            "x-key": self.opts['api_key'],
        }

        payload = {
            "term": qry,
            "buckets": [],
            "lookuplevel": 0,
            "maxresults": 100,
            "timeout": 0,
            "datefrom": "",
            "dateto": "",
            "sort": 4,
            "media": 0,
            "terminate": []
        }

        if qtype == "phonebook":
            payload['target'] = 0  # all selector types

        url = 'https://' + self.opts['base_url'] + '/' + qtype + '/search'
        res = self.sf.fetchUrl(url, postData=json.dumps(payload),
                               headers=headers, timeout=self.opts['_fetchtimeout'])

        ret = self.checkResponse(res, qry)
        if ret is None:
            return None

        # status 0 = search started; 1 = invalid term; 2 = too many concurrent searches.
        # The SDK reads only 'id' from a phonebook search reply, so a missing status is not an error.
        if ret.get('status', 0) != 0 or not ret.get('id'):
            self.info(f"IntelligenceX did not start a search for {qry} (status {ret.get('status')})")
            return None

        # Craft API URL with the id to return results
        resulturl = f"{url}/result?id={ret['id']}&limit=100"
        limit = 30
        count = 0
        status = 3  # status 3 = No results yet, keep trying. 0 = Success with results
        while status in [3, 0] and count < limit:
            if self.checkForStop():
                return None

            res = self.sf.fetchUrl(resulturl, headers=headers, timeout=self.opts['_fetchtimeout'])
            ret = self.checkResponse(res, qry)
            if ret is None:
                break

            status = ret.get('status')
            count += 1

            retdata.append(ret)
            # No more results left (1) or search ID not found (2)
            if status in [1, 2]:
                break

            time.sleep(1)

        return retdata

    @staticmethod
    def addedTs(added):
        """Parse an IntelligenceX 'added' timestamp (2020-01-01T10:00:00.123456Z) as UTC milliseconds."""
        if not added or not isinstance(added, str):
            return None
        try:
            dt = datetime.strptime(added.split(".")[0].rstrip("Z"), '%Y-%m-%dT%H:%M:%S')
        except ValueError:
            return None
        return int(dt.replace(tzinfo=timezone.utc).timestamp()) * 1000

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        if self.opts['api_key'] == "" or self.opts['base_url'] == "":
            self.error("You enabled sfp_intelx but did not set an API key and/or base URL!")
            self.errorState = True
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName.startswith("AFFILIATE") and not self.opts['checkaffiliates']:
            return

        if eventName == 'CO_HOSTED_SITE' and not self.opts['checkcohosts']:
            return

        data = self.query(eventData, "intelligent")

        # A fatal reply (bad key, no credits) stops here; an empty or refused
        # intelligent search still leaves the phonebook search to run.
        if self.errorState:
            return

        if data:
            self.info("Found IntelligenceX leak data for " + eventData)
        agelimit = int(time.time() * 1000) - (86400000 * self.opts['maxage'])
        reported = set()
        for info in data or []:
            for rec in info.get("records") or []:
                try:
                    last_seen = self.addedTs(rec.get('added'))
                    if self.opts['maxage'] > 0 and last_seen is not None and last_seen < agelimit:
                        self.debug("Record found but too old, skipping.")
                        continue

                    bucket = rec.get('bucket') or ''
                    val = None
                    evt = None
                    if "pastes" in bucket:
                        evt = "LEAKSITE_URL"
                        keyvalues = rec.get('keyvalues') or []
                        if keyvalues and isinstance(keyvalues[0], dict):
                            val = keyvalues[0].get('value')
                    if bucket.startswith("darknet."):
                        evt = "DARKNET_MENTION_URL"
                        val = rec.get('name')

                    if not val or not evt:
                        # Try generically extracting it
                        if "systemid" not in rec:
                            continue
                        evt = "LEAKSITE_URL"
                        val = "https://intelx.io/?did=" + rec['systemid']
                except Exception as e:
                    self.error(f"Error processing content from IntelX: {e}")
                    continue

                if (evt, val) in reported:
                    continue
                reported.add((evt, val))

                # Notify other modules of what you've found
                e = SpiderFootEvent(evt, val, self.__name__, event)
                self.notifyListeners(e)

        if "public.intelx.io" in self.opts['base_url'] or eventName != "INTERNET_NAME":
            return

        data = self.query(eventData, "phonebook")
        if data is None:
            return

        self.info(f"Found IntelligenceX host and email data for {eventData}")
        for info in data:
            for rec in info.get("selectors") or []:
                try:
                    val = rec.get('selectorvalueh') or rec.get('selectorvalue')
                    if not val or not isinstance(val, str):
                        self.debug("Selector without a value, skipping.")
                        continue
                    evt = None
                    # The phonebook matches selectors that merely contain the
                    # term, so keep only those that belong to the target.
                    if rec['selectortype'] == 1:  # Email
                        if not self.getTarget().matches(val.lower().split("@")[-1], includeChildren=True, includeParents=True):
                            continue
                        evt = "EMAILADDR"
                        if val.split("@")[0] in self.opts['_genericusers'].split(","):
                            evt = "EMAILADDR_GENERIC"
                    if rec['selectortype'] == 2:  # Domain
                        if val == eventData:
                            continue
                        if not self.getTarget().matches(val.lower(), includeChildren=True, includeParents=True):
                            continue
                        evt = "INTERNET_NAME"
                    if rec['selectortype'] == 3:  # URL
                        if not self.getTarget().matches(self.sf.urlFQDN(val.lower()), includeChildren=True, includeParents=True):
                            continue
                        evt = "LINKED_URL_INTERNAL"

                    if not val or not evt:
                        self.debug("Unexpected record, skipping.")
                        continue
                except Exception as e:
                    self.error(f"Error processing content from IntelX: {e}")
                    continue

                if (evt, val) in reported:
                    continue
                reported.add((evt, val))

                # Notify other modules of what you've found
                e = SpiderFootEvent(evt, val, self.__name__, event)
                self.notifyListeners(e)

                if evt == "INTERNET_NAME" and self.sf.isDomain(val, self.opts['_internettlds']):
                    e = SpiderFootEvent("DOMAIN_NAME", val, self.__name__, event)
                    self.notifyListeners(e)

# End of sfp_intelx class
