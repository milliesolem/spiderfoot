# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_virustotal
# Purpose:      Query VirusTotal for identified IP addresses.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     21/03/2014
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_virustotal(SpiderFootPlugin):

    meta = {
        'name': "VirusTotal",
        'summary': "Obtain information from VirusTotal about identified IP addresses and domains.",
        'flags': ["apikey"],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"],
        'dataSource': {
            'website': "https://www.virustotal.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://docs.virustotal.com/reference/overview",
                "https://docs.virustotal.com/reference/ip-object",
                "https://docs.virustotal.com/reference/domains-object",
                "https://docs.virustotal.com/reference/public-vs-premium-api"
            ],
            'apiKeyInstructions': [
                "Visit https://www.virustotal.com/",
                "Register a free account",
                "Click on your profile",
                "Click on API Key",
                "The API key is listed under 'API Key'"
            ],
            'favIcon': "https://www.virustotal.com/gui/images/favicon.png",
            'logo': "https://www.virustotal.com/gui/images/logo.svg",
            'description': "Analyze suspicious files and URLs to detect types of malware, "
            "automatically share them with the security community.",
        }
    }

    opts = {
        'api_key': '',
        'verify': True,
        'publicapi': True,
        'checkcohosts': True,
        'checkaffiliates': True,
        'netblocklookup': True,
        'maxnetblock': 24,
        'subnetlookup': True,
        'maxsubnet': 24
    }

    optdescs = {
        'api_key': 'VirusTotal API Key.',
        'publicapi': 'Are you using a public key? If so SpiderFoot will pause for 15 seconds after each query to stay within the public API limit of 4 requests per minute.',
        'checkcohosts': 'Check co-hosted sites?',
        'checkaffiliates': 'Check affiliates?',
        'netblocklookup': 'Look up all IPs on netblocks deemed to be owned by your target for possible hosts on the same target subdomain/domain?',
        'maxnetblock': 'If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)',
        'subnetlookup': 'Look up all IPs on subnets which your target is a part of?',
        'maxsubnet': 'If looking up subnets, the maximum subnet size to look up all the IPs within (CIDR value, 24 = /24, 16 = /16, etc.)',
        'verify': 'Verify that any hostnames found on the target domain still resolve?'
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return [
            "IP_ADDRESS",
            "AFFILIATE_IPADDR",
            "INTERNET_NAME",
            "CO_HOSTED_SITE",
            "NETBLOCK_OWNER",
            "NETBLOCK_MEMBER"
        ]

    def producedEvents(self):
        return [
            "MALICIOUS_IPADDR",
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_COHOST",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_NETBLOCK",
            "MALICIOUS_SUBNET",
            "INTERNET_NAME",
            "AFFILIATE_INTERNET_NAME",
            "INTERNET_NAME_UNRESOLVED",
            "AFFILIATE_INTERNET_NAME_UNRESOLVED",
            "DOMAIN_NAME",
            "AFFILIATE_DOMAIN_NAME"
        ]

    def query(self, url, qry):
        """Fetch a VirusTotal API v3 object.

        Args:
            url (str): API v3 URL
            qry (str): IP address or domain, for logging

        Returns:
            dict: the 'data' object of the reply
        """
        res = self.sf.fetchUrl(
            url,
            timeout=self.opts['_fetchtimeout'],
            useragent="SpiderFoot",
            headers={
                'x-apikey': self.opts['api_key'],
                'Accept': 'application/json',
            }
        )

        # Public API is limited to 4 queries per minute
        if self.opts['publicapi']:
            time.sleep(15)

        if res['code'] in ["401", "403"]:
            self.error("VirusTotal API key seems to have been rejected.")
            self.errorState = True
            return None

        if res['code'] == "429":
            self.error("VirusTotal API quota exceeded.")
            self.errorState = True
            return None

        if res['code'] == "404":
            self.info(f"No VirusTotal info found for {qry}")
            return None

        if res['code'] != "200" or not res['content']:
            self.info(f"No VirusTotal info found for {qry} (HTTP {res['code']})")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from VirusTotal: {e}")
            return None

        if not isinstance(data, dict) or not isinstance(data.get('data'), dict):
            self.error("Unexpected response from VirusTotal.")
            return None

        return data['data']

    def queryIp(self, qry):
        return self.query(f"https://www.virustotal.com/api/v3/ip_addresses/{qry}", qry)

    def queryDomain(self, qry, relationships=False):
        url = f"https://www.virustotal.com/api/v3/domains/{qry}"
        if relationships:
            url += "?relationships=subdomains,siblings"
        return self.query(url, qry)

    @staticmethod
    def related(info, relationship):
        """Return the ids of the related objects included in an object."""
        rel = (info.get('relationships') or {}).get(relationship) or {}
        items = rel.get('data') or []
        return [i['id'] for i in items if isinstance(i, dict) and i.get('id')]

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "":
            self.error(
                f"You enabled {self.__class__.__name__} but did not set an API key!"
            )
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName.startswith("AFFILIATE") and not self.opts['checkaffiliates']:
            return

        if eventName == 'CO_HOSTED_SITE' and not self.opts['checkcohosts']:
            return

        if eventName == 'NETBLOCK_OWNER':
            if not self.opts['netblocklookup']:
                return

            net_size = IPNetwork(eventData).prefixlen
            max_netblock = self.opts['maxnetblock']
            if net_size < max_netblock:
                self.debug(f"Network size {net_size} bigger than permitted: {max_netblock}")
                return

        if eventName == 'NETBLOCK_MEMBER':
            if not self.opts['subnetlookup']:
                return

            net_size = IPNetwork(eventData).prefixlen
            max_subnet = self.opts['maxsubnet']
            if net_size < max_subnet:
                self.debug(f"Network size {net_size} bigger than permitted: {max_subnet}")
                return

        qrylist = list()
        if eventName.startswith("NETBLOCK_"):
            for ipaddr in IPNetwork(eventData):
                qrylist.append(str(ipaddr))
                self.results[str(ipaddr)] = True
        else:
            qrylist.append(eventData)

        for addr in qrylist:
            if self.checkForStop() or self.errorState:
                return

            if self.sf.validIP(addr) or self.sf.validIP6(addr):
                info = self.queryIp(addr)
                infotype = "ip-address"
            else:
                info = self.queryDomain(addr, relationships=(eventName == "INTERNET_NAME"))
                infotype = "domain"

            if info is None:
                continue

            stats = (info.get('attributes') or {}).get('last_analysis_stats') or {}
            try:
                malicious = int(stats.get('malicious') or 0)
            except (TypeError, ValueError):
                malicious = 0

            if malicious > 0:
                self.info(f"Found VirusTotal detections for {addr}")

                if eventName == "IP_ADDRESS":
                    evt = "MALICIOUS_IPADDR"
                elif eventName == "NETBLOCK_OWNER":
                    evt = "MALICIOUS_NETBLOCK"
                elif eventName == "NETBLOCK_MEMBER":
                    # A neighbour on the same subnet, not an address of the target.
                    evt = "MALICIOUS_SUBNET"
                elif eventName == "AFFILIATE_IPADDR":
                    evt = "MALICIOUS_AFFILIATE_IPADDR"
                elif eventName == "INTERNET_NAME":
                    evt = "MALICIOUS_INTERNET_NAME"
                elif eventName == "AFFILIATE_INTERNET_NAME":
                    evt = "MALICIOUS_AFFILIATE_INTERNET_NAME"
                else:
                    evt = "MALICIOUS_COHOST"

                infourl = f"<SFURL>https://www.virustotal.com/gui/{infotype}/{addr}</SFURL>"

                e = SpiderFootEvent(
                    evt, f"VirusTotal [{addr}]\n{infourl}",
                    self.__name__,
                    event
                )
                self.notifyListeners(e)

            if eventName != "INTERNET_NAME":
                continue

            # Subdomains and siblings (domains sharing the parent) are
            # additional hosts within the target, or affiliates otherwise.
            domains = self.related(info, 'subdomains') + self.related(info, 'siblings')

            for domain in sorted(set(domains)):
                if domain in self.results:
                    continue

                if self.getTarget().matches(domain):
                    evt_type = 'INTERNET_NAME'
                else:
                    evt_type = 'AFFILIATE_INTERNET_NAME'

                if self.opts['verify'] and not self.sf.resolveHost(domain) and not self.sf.resolveHost6(domain):
                    self.debug(f"Host {domain} could not be resolved")
                    evt_type += '_UNRESOLVED'

                evt = SpiderFootEvent(evt_type, domain, self.__name__, event)
                self.notifyListeners(evt)

                if self.sf.isDomain(domain, self.opts['_internettlds']):
                    if evt_type.startswith('AFFILIATE'):
                        evt = SpiderFootEvent('AFFILIATE_DOMAIN_NAME', domain, self.__name__, event)
                        self.notifyListeners(evt)
                    else:
                        evt = SpiderFootEvent('DOMAIN_NAME', domain, self.__name__, event)
                        self.notifyListeners(evt)

# End of sfp_virustotal class
