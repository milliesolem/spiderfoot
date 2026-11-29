# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_dnsgrep
# Purpose:     SpiderFoot plug-in for retrieving host names under a domain from
#              the bufferover.run DNS API.
#              - https://tls.bufferover.run/
#              - https://github.com/erbbysam/DNSGrep
#
#              The module used the keyless DNSGrep endpoint at
#              dns.bufferover.run, which served Rapid7 Project Sonar forward
#              and reverse DNS data. Rapid7 stopped publishing that data in
#              2022 and dns.bufferover.run no longer resolves. The same
#              operator serves the same /dns?q=.<domain> lookup from
#              tls.bufferover.run, over TLS certificates seen in scans of
#              IPv4 space, behind a (free) API key.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2020-03-14
# Copyright:   (c) bcoles 2020
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

HOSTNAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z0-9\-]{2,63}")


class sfp_dnsgrep(SpiderFootPlugin):

    meta = {
        'name': "BufferOver (DNSGrep)",
        'summary': "Obtain host names under a domain from TLS certificates seen in IPv4 scans, using the bufferover.run DNS API.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Passive DNS"],
        'dataSource': {
            'website': "https://tls.bufferover.run/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://tls.bufferover.run/",
                "https://rapidapi.com/projectxio/api/bufferover-run-tls",
                "https://github.com/erbbysam/DNSGrep"
            ],
            'apiKeyInstructions': [
                "Visit https://tls.bufferover.run/",
                "Under the Free plan (100 requests a month, non-commercial use), enter your email address "
                "in the 'Request a x-api-key header' form and submit it",
                "Use the key you are sent as the API key; it goes in the x-api-key header",
                "The paid Pro and Ultra plans are sold through RapidAPI "
                "(https://rapidapi.com/projectxio/api/bufferover-run-tls/pricing) and use a different host "
                "that this module does not query"
            ],
            'favIcon': "https://dgfm6y5owtm93.cloudfront.net/favicon.ico",
            'logo': "https://dgfm6y5owtm93.cloudfront.net/small.PNG",
            'description': "tls.bufferover.run offers fast domain name lookups for TLS certificates in IPv4 space. "
            "Each result pairs an IP address with the common name or SNI value of a certificate it served. "
            "It is the successor of the DNSGrep endpoint that served Rapid7 Project Sonar DNS data.",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'timeout': 30,
        'dns_resolve': True
    }

    # Option descriptions
    optdescs = {
        'api_key': "tls.bufferover.run API key (x-api-key).",
        'timeout': "Query timeout, in seconds.",
        'dns_resolve': "DNS resolve each identified domain."
    }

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

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["DOMAIN_NAME"]

    # What events this module produces
    def producedEvents(self):
        return ["INTERNET_NAME", "INTERNET_NAME_UNRESOLVED", "RAW_RIR_DATA"]

    def query(self, qry):
        """Look up the names under a domain.

        Args:
            qry (str): domain

        Returns:
            dict: the decoded response ({"Meta": {...}, "Results": [...]}), or None
        """
        params = urllib.parse.urlencode({'q': '.' + qry})

        res = self.sf.fetchUrl(
            f"https://tls.bufferover.run/dns?{params}",
            timeout=self.opts['timeout'],
            useragent=self.opts['_useragent'],
            headers={'x-api-key': self.opts['api_key']}
        )

        if res['code'] in ('401', '403'):
            # API Gateway answers {"message":"Forbidden"} for a missing or unknown key.
            self.error(f"bufferover.run rejected the API key (HTTP {res['code']}: {str(res['content'])[:80]})")
            self.errorState = True
            return None

        if res['code'] == '429':
            self.error("You are being rate-limited by bufferover.run (monthly request quota exceeded)")
            self.errorState = True
            return None

        if res['content'] is None:
            self.info(f"No results found for {qry}")
            return None

        if res['code'] != '200':
            self.error(f"Unexpected HTTP response code {res['code']} from bufferover.run for {qry}")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from bufferover.run: {e}")
            return None

        if not isinstance(data, dict):
            self.error(f"Unexpected response from bufferover.run for {qry}")
            return None

        meta = data.get('Meta')
        if isinstance(meta, dict) and meta.get('Errors'):
            self.error(f"bufferover.run reported errors for {qry}: {meta.get('Errors')}")

        return data

    @staticmethod
    def hostnames(data):
        """Host names in a bufferover.run response, lower case, in response order.

        "Results" rows read "<ip>,<sha256 certificate hash>,<certificate organization>,<CN or SNI>";
        the organization may itself contain commas, so the name is the last field. The
        retired endpoint's "FDNS_A" and "RDNS" rows read "<ip>,<name>".

        Args:
            data (dict): decoded response

        Returns:
            list: host names
        """
        names = list()
        for key in ('Results', 'FDNS_A', 'RDNS'):
            rows = data.get(key)
            if not isinstance(rows, list):
                continue

            for row in rows:
                if not isinstance(row, str) or ',' not in row:
                    continue

                name = row.rsplit(',', 1)[-1].strip().lower().rstrip('.')
                if name.startswith('*.'):
                    name = name[2:]

                # A certificate CN need not be a host name ("Plesk", "localhost").
                if not HOSTNAME.fullmatch(name) or len(name) > 253:
                    continue

                if name not in names:
                    names.append(name)

        return names

    # Handle events sent to this module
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

        data = self.query(eventData)

        if data is None:
            self.info("No DNS records found for " + eventData)
            return

        domains = self.hostnames(data)
        if not domains:
            self.info("No host names found for " + eventData)
            return

        evt = SpiderFootEvent('RAW_RIR_DATA', json.dumps(data), self.__name__, event)
        self.notifyListeners(evt)

        for domain in domains:
            if self.checkForStop():
                return

            if domain == eventData.lower() or domain in self.reported:
                continue

            if not self.getTarget().matches(domain, includeParents=True):
                continue

            self.reported[domain] = True

            evt_type = "INTERNET_NAME"

            if self.opts["dns_resolve"] and not self.sf.resolveHost(domain) and not self.sf.resolveHost6(domain):
                self.debug(f"Host {domain} could not be resolved")
                evt_type += "_UNRESOLVED"

            evt = SpiderFootEvent(evt_type, domain, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_dnsgrep class
