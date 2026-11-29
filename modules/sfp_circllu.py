# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_circllu
# Purpose:      Query circl.lu using their API
#
# Author:      Steve Micallef
#
# Created:     16/02/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import base64
import json
import re
import time

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_circllu(SpiderFootPlugin):

    meta = {
        'name': "CIRCL.LU",
        'summary': "Obtain information from CIRCL.LU's Passive DNS and Passive SSL databases.",
        'flags': ["apikey"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://www.circl.lu/",
            'model': "FREE_AUTH_UNLIMITED",
            'references': [
                "https://www.circl.lu/services/passive-dns/",
                "https://www.circl.lu/services/passive-ssl/",
                "https://datatracker.ietf.org/doc/draft-dulaunoy-dnsop-passive-dns-cof/",
                "https://www.circl.lu/services/"
            ],
            'apiKeyInstructions': [
                "Visit https://www.circl.lu/contact/",
                "Request access to the Passive DNS and Passive SSL services by e-mail (info@circl.lu), "
                "describing your affiliation and intended use",
                "The login and password will be provided once approved"
            ],
            'favIcon': "https://www.google.com/s2/favicons?domain=https://www.circl.lu/",
            'logo': "https://www.circl.lu/assets/images/circl-logo.png",
            'description': "The Computer Incident Response Center Luxembourg (CIRCL) is a government-driven initiative "
            "designed to gather, review, report and respond to computer security threats and incidents.\n"
            "CIRCL provides a reliable and trusted point of contact for any users, companies and organizations "
            "based in Luxembourg, for the handling of attacks and incidents. "
            "Its team of experts acts like a fire brigade, with the ability to react promptly and "
            "efficiently whenever threats are suspected, detected or incidents occur.",
        }
    }

    # Default options
    opts = {
        "api_key_login": "",
        "api_key_password": "",
        "age_limit_days": 0,
        "verify": True,
        "cohostsamedomain": False,
        "maxcohost": 100
    }

    # Option descriptions
    optdescs = {
        "api_key_login": "CIRCL.LU login.",
        "api_key_password": "CIRCL.LU password.",
        "age_limit_days": "Ignore any Passive DNS records older than this many days. 0 = unlimited.",
        "verify": "Verify co-hosts are valid by checking if they still resolve to the shared IP.",
        "cohostsamedomain": "Treat co-hosted sites on the same target domain as co-hosting?",
        'maxcohost': "Stop reporting co-hosted sites after this many are found, as it would likely indicate web hosting."
    }

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    errorState = False
    cohostcount = 0

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.cohostcount = 0

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["INTERNET_NAME", "NETBLOCK_OWNER", "IP_ADDRESS", "DOMAIN_NAME"]

    # What events this module produces
    def producedEvents(self):
        return ["IP_ADDRESS", "SSL_CERTIFICATE_ISSUED", "CO_HOSTED_SITE"]

    def query(self, qry, qtype):
        if self.errorState:
            return None

        if qtype == "PDNS":
            url = "https://www.circl.lu/pdns/query/" + qry
        else:
            url = "https://www.circl.lu/v2pssl/query/" + qry

        secret = self.opts['api_key_login'] + ':' + self.opts['api_key_password']
        b64_val = base64.b64encode(secret.encode('utf-8'))
        headers = {
            'Authorization': f"Basic {b64_val.decode('utf-8')}"
        }

        # Be more forgiving with the timeout as some queries for subnets can be slow
        res = self.sf.fetchUrl(url, timeout=30,
                               useragent="SpiderFoot", headers=headers)

        if res['code'] in ["401", "403", "429"]:
            self.error(f"CIRCL.LU access seems to have been rejected or you have exceeded usage limits (HTTP {res['code']}).")
            self.errorState = True
            return None

        if res['code'] not in ["200", "201"]:
            self.info(f"CIRCL.LU returned HTTP {res['code']} for {qry}")
            return None

        if not res['content']:
            self.info("No CIRCL.LU info found for " + qry)
            return None

        return res['content']

    def isHostname(self, name):
        if not name or self.sf.validIP(name) or self.sf.validIP6(name):
            return False
        return re.match(r'^([a-z0-9_\-]+\.)+[a-z0-9\-]+$', name) is not None

    def pdnsRecords(self, content):
        """Parse a Passive DNS reply (one COF JSON record per line).

        Args:
            content (str): response body

        Returns:
            list: records with lower-cased rrname/rdata, upper-cased rrtype and an integer time_last
        """
        records = list()
        for line in content.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception as e:
                self.debug(f"Invalid record returned from CIRCL.LU: {e}")
                continue
            if not isinstance(rec, dict):
                continue
            try:
                # dribble (Passive DNS 2.0) serialises the timestamps as strings
                time_last = int(rec.get('time_last') or 0)
            except (TypeError, ValueError):
                time_last = 0
            records.append({
                'rrname': str(rec.get('rrname') or '').strip().rstrip('.').lower(),
                'rdata': str(rec.get('rdata') or '').strip().rstrip('.').lower(),
                'rrtype': str(rec.get('rrtype') or '').upper(),
                'time_last': time_last,
            })

        # The COF draft puts the owner name in rrname and the value in rdata,
        # but the examples on https://www.circl.lu/services/passive-dns/ have
        # them the other way round. An owner name is never an address and
        # never holds spaces, so an rrname that is an IP or an MX/SOA/TXT
        # style value tells which layout this reply uses.
        if any(self.isValueNotOwner(r['rrname']) for r in records):
            for r in records:
                r['rrname'], r['rdata'] = r['rdata'], r['rrname']

        return records

    def isValueNotOwner(self, rrname):
        if not rrname:
            return False
        return self.sf.validIP(rrname) or self.sf.validIP6(rrname) or re.search(r'\s', rrname) is not None

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        ret = None

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Ignore messages from myself
        if srcModuleName == "sfp_circllu":
            self.debug("Ignoring " + eventName + ", from self.")
            return

        if self.opts['api_key_login'] == "" or self.opts['api_key_password'] == "":
            self.error("You enabled sfp_circllu but did not set an credentials!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName in ['IP_ADDRESS', 'NETBLOCK_OWNER']:
            # CIRCL.LU limit the maximum subnet size to 23
            # http://circl.lu/services/passive-ssl/
            if "/" in eventData:
                addr, mask = eventData.split("/", 1)
                if not mask.isdigit() or int(mask) < 23:
                    self.debug("Network size bigger than permitted by CIRCL.LU.")
                else:
                    ret = self.query(eventData, "PSSL")
                    if not ret:
                        self.info("No CIRCL.LU passive SSL data found for " + eventData)
            else:
                ret = self.query(eventData, "PSSL")
                if not ret:
                    self.info("No CIRCL.LU passive SSL data found for " + eventData)

            if ret:
                try:
                    j = json.loads(ret)
                except Exception as e:
                    self.error("Invalid response returned from CIRCL.LU: " + str(e))
                    j = None

                # {"<ip>": {"certificates": [<sha1>, ..], "subjects": {<sha1>: {"values": [<subject DN>]}}}}
                for ip, info in (j.items() if isinstance(j, dict) else []):
                    if not isinstance(info, dict):
                        continue

                    # Generate an event for the IP first, and then link the
                    # certs to that event.
                    ipe = event
                    if ip != eventData:
                        if not self.sf.validIP(ip):
                            continue
                        ipe = SpiderFootEvent("IP_ADDRESS", ip, self.__name__, event)
                        self.notifyListeners(ipe)

                    subjects = info.get('subjects')
                    if not isinstance(subjects, dict):
                        continue

                    reported = set()
                    for subject in subjects.values():
                        values = subject.get('values') if isinstance(subject, dict) else None
                        for value in values or []:
                            if not isinstance(value, str) or value in reported:
                                continue
                            # Only certificates issued to a host name; CA
                            # subjects such as "CN=GeoTrust SSL CA" are skipped.
                            if not re.search(r"CN=[a-zA-Z0-9\-\*\.]+$", value, re.IGNORECASE):
                                continue
                            reported.add(value)
                            e = SpiderFootEvent("SSL_CERTIFICATE_ISSUED", value, self.__name__, ipe)
                            self.notifyListeners(e)

        if eventName in ['IP_ADDRESS', 'INTERNET_NAME', 'DOMAIN_NAME']:
            ret = self.query(eventData, "PDNS")
            if not ret:
                self.info("No CIRCL.LU passive DNS data found for " + eventData)
                return

            qry = eventData.rstrip('.').lower()
            age_limit_ts = int(time.time()) - (86400 * self.opts['age_limit_days'])

            cohosts = list()
            for rec in self.pdnsRecords(ret):
                if self.opts['age_limit_days'] > 0 and rec['time_last'] < age_limit_ts:
                    self.debug("Record found but too old, skipping.")
                    continue

                # Only records pointing at our IP / name, from another name
                if rec['rdata'] != qry:
                    continue

                # Hosts whose address record is our IP, or aliases (CNAME)
                # of our name. NS, MX, SOA and PTR records say nothing about
                # co-hosting.
                if eventName == "IP_ADDRESS" and rec['rrtype'] not in ['A', 'AAAA']:
                    continue
                if eventName in ["INTERNET_NAME", "DOMAIN_NAME"] and rec['rrtype'] != "CNAME":
                    continue

                co = rec['rrname']
                if not self.isHostname(co) or co in cohosts:
                    continue

                if not self.getTarget().matches(co):
                    # We found a co-host
                    cohosts.append(co)

            for co in cohosts:
                if eventName == "IP_ADDRESS" and (self.opts['verify'] and not self.sf.validateIP(co, eventData)):
                    self.debug("Host no longer resolves to our IP.")
                    continue

                if not self.opts['cohostsamedomain']:
                    if self.getTarget().matches(co, includeParents=True):
                        self.debug("Skipping " + co + " because it is on the same domain.")
                        continue

                if self.cohostcount < self.opts['maxcohost']:
                    e = SpiderFootEvent("CO_HOSTED_SITE", co, self.__name__, event)
                    self.notifyListeners(e)
                    self.cohostcount += 1

# End of sfp_circllu class
