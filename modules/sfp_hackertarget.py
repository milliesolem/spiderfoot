# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_hackertarget
# Purpose:      SpiderFoot plug-in to search HackerTarget.com for hosts sharing
#               the same IP. Optionally, also perform a basic TCP/UDP port scan
#               for commonly open ports using HackerTarget.com port scan tools.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     12/04/2014
# Copyright:   (c) Steve Micallef 2014
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import time
import urllib.parse

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_hackertarget(SpiderFootPlugin):

    meta = {
        'name': "HackerTarget",
        'summary': "Search HackerTarget.com for hosts sharing the same IP.",
        'flags': ["apikey-optional"],
        'useCases': ["Footprint", "Investigate"],
        'categories': ["Passive DNS"],
        'dataSource': {
            'website': "https://hackertarget.com/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://hackertarget.com/ip-tools/",
                "https://hackertarget.com/reverse-ip-lookup/",
                "https://hackertarget.com/zone-transfer/"
            ],
            'apiKeyInstructions': [
                "An API key is optional: without one HackerTarget allows 50 API calls per day per IP address",
                "Visit https://hackertarget.com/scan-membership/ and purchase a membership",
                "Log in and open the user dashboard",
                "The API key is listed on the dashboard"
            ],
            'favIcon': "https://www.google.com/s2/favicons?domain=https://hackertarget.com/",
            'logo': "https://hackertarget.com/wp-content/uploads/2018/03/online-security.png",
            'description': "Simplify the security assessment process with hosted vulnerability scanners. "
            "From attack surface discovery to vulnerability identification, "
            "actionable network intelligence for IT & security operations. "
            "Proactively hunt for security weakness. "
            "Pivot from attack surface discovery to vulnerability identification.",
        }
    }

    opts = {
        'api_key': '',
        'cohostsamedomain': False,
        'verify': True,
        'netblocklookup': True,
        'maxnetblock': 24,
        'maxcohost': 100,
        'http_headers': False,
    }

    optdescs = {
        'api_key': "Optional HackerTarget membership API key. Raises the daily API quota.",
        'cohostsamedomain': "Treat co-hosted sites on the same target domain as co-hosting?",
        'verify': "Verify co-hosts are valid by checking if they still resolve to the shared IP.",
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible blacklisted hosts on the same target subdomain/domain?",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'maxcohost': "Stop reporting co-hosted sites after this many are found, as it would likely indicate web hosting.",
        'http_headers': "Retrieve IP HTTP headers using HackerTarget.com",
    }

    results = None
    errorState = False
    cohostcount = 0

    # HackerTarget allows 2 requests per second and answers HTTP 429 beyond that
    requestInterval = 0.5
    lastRequest = 0.0

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.cohostcount = 0
        self.errorState = False
        self.lastRequest = 0.0

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "IP_ADDRESS",
            "NETBLOCK_OWNER",
            'DOMAIN_NAME_PARENT'
        ]

    def producedEvents(self):
        return [
            "CO_HOSTED_SITE",
            "IP_ADDRESS",
            'WEBSERVER_HTTPHEADERS',
            'RAW_DNS_RECORDS',
            'INTERNET_NAME',
            'INTERNET_NAME_UNRESOLVED',
            'DOMAIN_NAME',
            'AFFILIATE_DOMAIN_NAME',
            'AFFILIATE_INTERNET_NAME',
            'AFFILIATE_INTERNET_NAME_UNRESOLVED'
        ]

    def query(self, tool, qry):
        """Query a HackerTarget API tool

        Args:
            tool (str): API tool name (path), such as reverseiplookup
            qry (str): IP address or host name

        Returns:
            str: plain text response, or None on error
        """
        params = urllib.parse.urlencode({
            'q': qry
        })

        headers = dict()
        if self.opts.get('api_key'):
            headers['X-API-Key'] = self.opts['api_key']

        wait = self.lastRequest + self.requestInterval - time.monotonic()
        if wait > 0:
            time.sleep(wait)

        res = self.sf.fetchUrl(
            f"https://api.hackertarget.com/{tool}/?{params}",
            useragent=self.opts['_useragent'],
            timeout=self.opts['_fetchtimeout'],
            headers=headers
        )

        self.lastRequest = time.monotonic()

        if res['code'] == '429':
            self.error("You are being rate-limited by HackerTarget")
            self.errorState = True
            return None

        if res['content'] is None:
            self.error(f"Unable to fetch {tool} results for {qry} from HackerTarget.com.")
            return None

        content = res['content'].strip()

        # Errors are reported in the body with HTTP 200, for example:
        # "API count exceeded - Increase Quota with Membership"
        if 'api count exceeded' in content.lower():
            self.error("HackerTarget API quota exceeded")
            self.errorState = True
            return None

        if res['code'] in ['401', '403']:
            self.error("HackerTarget rejected the API key")
            self.errorState = True
            return None

        if res['code'] != '200':
            self.error(f"Unexpected HTTP response code {res['code']} from HackerTarget")
            return None

        # "Error invalid key" when a membership key is wrong
        if content.lower().startswith('error') and 'key' in content.lower():
            self.error(f"HackerTarget rejected the API key: {content}")
            self.errorState = True
            return None

        # "error check your search parameter", "error invalid host", ...
        if content.lower().startswith('error'):
            self.debug(f"HackerTarget {tool} returned an error for {qry}: {content}")
            return None

        return content

    def httpHeaders(self, ip):
        """Retrieve HTTP headers for IP address

        Args:
            ip (str): IPv4 address

        Returns:
            dict: HTTP headers
        """
        content = self.query('httpheaders', ip)

        if content is None:
            return None

        if not content.startswith('HTTP/'):
            self.debug(f"Found no HTTP headers for {ip}")
            return None

        # Redirects are followed and every response is listed in turn;
        # keep the headers of the final response.
        blocks = re.split(r'^(?=HTTP/)', content, flags=re.MULTILINE)
        block = [b for b in blocks if b.strip()][-1]

        headers = dict()

        for header in block.splitlines():
            if ': ' not in header:
                continue
            k = header.split(': ')[0].lower()
            v = ': '.join(header.split(': ')[1:])
            headers[k] = v

        return headers

    def zoneTransfer(self, domain):
        """Retrieve DNS zone transfer

        Args:
            domain (str): domain name

        Returns:
            list: DNS zone
        """
        content = self.query('zonetransfer', domain)

        if content is None:
            return None

        records = list()

        for record in content.splitlines():
            if record.strip().startswith(';'):
                continue
            if record.strip() == '':
                continue
            records.append(record.strip())

        return records

    def reverseIpLookup(self, ip):
        """Reverse lookup hosts on the same IP address

        Args:
            ip (str): IPv4 address

        Returns:
            list: (co)hosts on provided IP addresses
        """
        content = self.query('reverseiplookup', ip)

        if content is None:
            return None

        # "No DNS A records found for ..."
        if "No records" in content or "No DNS A records" in content:
            return None

        hosts = [h.strip() for h in content.split('\n') if h.strip()]

        self.debug(f"Found {len(hosts)} on {ip}")

        return hosts

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        self.currentEventSrc = event

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if srcModuleName == "sfp_hackertarget" and eventName == "IP_ADDRESS":
            self.debug(f"Ignoring {eventName}, from self.")
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        if eventName == 'NETBLOCK_OWNER':
            if not self.opts['netblocklookup']:
                return

            max_netblock = self.opts['maxnetblock']
            net_size = IPNetwork(eventData).prefixlen
            if net_size < max_netblock:
                self.debug(f"Network size bigger than permitted: {net_size} > {max_netblock}")
                return

        if eventName == 'DOMAIN_NAME_PARENT':
            self.results[eventData] = True

            records = self.zoneTransfer(eventData)

            if not records:
                return

            # The transfer is attempted against every name server, so the
            # same zone is usually listed more than once.
            records = list(dict.fromkeys(records))

            evt = SpiderFootEvent('RAW_DNS_RECORDS', "\n".join(records), self.__name__, event)
            self.notifyListeners(evt)

            # Try and pull out individual records
            pat = re.compile(r"^(\S+)\.?\s+\d+\s+IN\s+[AC].*", re.IGNORECASE | re.DOTALL)
            hosts = list()
            for row in records:
                for strdata in re.findall(pat, row):
                    self.debug("Matched: " + strdata)
                    host = strdata[:-1] if strdata.endswith(".") else strdata
                    if host.lower() not in hosts:
                        hosts.append(host.lower())

            for host in hosts:
                if self.checkForStop():
                    return

                if self.getTarget().matches(host, includeChildren=True, includeParents=True):
                    evt_type = 'INTERNET_NAME'
                else:
                    evt_type = 'AFFILIATE_INTERNET_NAME'

                if self.opts['verify'] and not self.sf.resolveHost(host) and not self.sf.resolveHost6(host):
                    self.debug(f"Host {host} could not be resolved")
                    evt_type += '_UNRESOLVED'

                evt = SpiderFootEvent(evt_type, host, self.__name__, event)
                self.notifyListeners(evt)

                if self.sf.isDomain(host, self.opts['_internettlds']):
                    if evt_type.startswith('AFFILIATE'):
                        evt = SpiderFootEvent('AFFILIATE_DOMAIN_NAME', host, self.__name__, event)
                        self.notifyListeners(evt)
                    else:
                        evt = SpiderFootEvent('DOMAIN_NAME', host, self.__name__, event)
                        self.notifyListeners(evt)

            return

        qrylist = list()
        if eventName.startswith("NETBLOCK_"):
            for ipaddr in IPNetwork(eventData):
                if str(ipaddr) not in self.results:
                    qrylist.append(str(ipaddr))
                    self.results[str(ipaddr)] = True
        else:
            qrylist.append(eventData)
            self.results[eventData] = True

        myres = list()

        for ip in qrylist:
            if self.checkForStop():
                return

            if self.errorState:
                return

            hosts = self.reverseIpLookup(ip)
            if not hosts:
                continue

            # For netblocks, create the IP address event once, so that co-hosts
            # and headers hang off a meaningful parent.
            if eventName == 'NETBLOCK_OWNER':
                pevent = SpiderFootEvent("IP_ADDRESS", ip, self.__name__, event)
                self.notifyListeners(pevent)
            else:
                pevent = event

            for h in hosts:
                if " " in h:
                    continue

                self.info(f"Found something on same IP: {h}")

                if not self.opts['cohostsamedomain']:
                    if self.getTarget().matches(h, includeParents=True):
                        self.debug(f"Skipping {h} because it is on the same domain.")
                        continue

                if h.lower() not in myres and h != ip:
                    if self.opts['verify'] and not self.sf.validateIP(h, ip):
                        self.debug(f"Host {h} no longer resolves to {ip}")
                        continue

                    if self.cohostcount < self.opts['maxcohost']:
                        evt = SpiderFootEvent("CO_HOSTED_SITE", h.lower(), self.__name__, pevent)
                        self.notifyListeners(evt)

                        myres.append(h.lower())
                        self.cohostcount += 1

            if self.opts.get('http_headers', True):
                http_headers = self.httpHeaders(ip)
                if http_headers is not None:
                    e = SpiderFootEvent('WEBSERVER_HTTPHEADERS', json.dumps(http_headers), self.__name__, pevent)
                    e.actualSource = ip
                    self.notifyListeners(e)

# End of sfp_hackertarget class
