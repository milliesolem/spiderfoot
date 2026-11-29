# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_whois
# Purpose:      SpiderFoot plug-in for searching Whois servers for domain names
#               and netblocks identified.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     06/04/2015
# Copyright:   (c) Steve Micallef 2012
# Licence:     MIT
# -------------------------------------------------------------------------------

import json

import ipwhois
import netaddr
import whois

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_whois(SpiderFootPlugin):

    meta = {
        'name': "Whois",
        'summary': "Perform a WHOIS look-up on domain names and owned netblocks, falling back to the registry's RDAP service.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Public Registries"],
        'dataSource': {
            'website': "https://www.iana.org/domains/root/db",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://www.icann.org/rdap",
                "https://data.iana.org/rdap/dns.json",
                "https://datatracker.ietf.org/doc/html/rfc9083"
            ],
            'description': "Registration data from the WHOIS servers of each registry and registrar, "
            "and from their RDAP services for registries that no longer run WHOIS "
            "(ICANN stopped requiring gTLD WHOIS on 28 January 2025).",
        }
    }

    # Default options
    opts = {
        'rdap': True
    }

    # Option descriptions
    optdescs = {
        'rdap': "Fall back to the registry's RDAP service (found through the IANA bootstrap file) when WHOIS gives no usable answer for a domain."
    }

    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["DOMAIN_NAME", "DOMAIN_NAME_PARENT", "NETBLOCK_OWNER", "NETBLOCKV6_OWNER",
                "CO_HOSTED_SITE_DOMAIN", "AFFILIATE_DOMAIN_NAME", "SIMILARDOMAIN"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["DOMAIN_WHOIS", "NETBLOCK_WHOIS", "DOMAIN_REGISTRAR",
                "CO_HOSTED_SITE_DOMAIN_WHOIS", "AFFILIATE_DOMAIN_WHOIS",
                "SIMILARDOMAIN_WHOIS"]

    def parseRdapBootstrap(self, content: str):
        """Read the service list out of the IANA RDAP bootstrap file.

        Args:
            content (str): bootstrap file (RFC 9224)

        Returns:
            list: services, or None when the file is unusable
        """
        try:
            services = json.loads(content).get('services')
        except Exception as e:
            self.debug(f"Error processing the IANA RDAP bootstrap file: {e}")
            return None

        if not isinstance(services, list) or not services:
            self.debug("The IANA RDAP bootstrap file lists no services")
            return None

        return services

    def rdapBaseUrl(self, domain: str):
        """Find the RDAP service of a domain's registry in the IANA bootstrap file.

        Args:
            domain (str): domain name

        Returns:
            str: RDAP base URL, or None
        """
        services = None
        bootstrap = self.sf.cacheGet("iana_rdap_dns", 72)

        if bootstrap:
            services = self.parseRdapBootstrap(bootstrap)

        if services is None:
            res = self.sf.fetchUrl(
                "https://data.iana.org/rdap/dns.json",
                timeout=self.opts.get('_fetchtimeout', 30),
                useragent=self.opts.get('_useragent', "SpiderFoot")
            )

            if res['code'] != "200" or not res['content']:
                self.debug("Unable to fetch the IANA RDAP bootstrap file")
                return None

            services = self.parseRdapBootstrap(res['content'])
            if services is None:
                return None

            # Only a bootstrap file that parses is cached
            self.sf.cachePut("iana_rdap_dns", res['content'])

        labels = domain.lower().strip('.').split('.')

        # Longest matching suffix wins (RFC 9224)
        for i in range(len(labels)):
            suffix = '.'.join(labels[i:])
            for service in services:
                try:
                    tlds, urls = service[0], service[1]
                except (IndexError, TypeError):
                    continue

                if suffix not in tlds or not urls:
                    continue

                for url in urls:
                    if url.startswith('https://'):
                        return url

                return urls[0]

        return None

    def queryRdap(self, domain: str):
        """Look a domain up in its registry's RDAP service.

        Args:
            domain (str): domain name

        Returns:
            tuple: (RDAP JSON text, registrar name) or (None, None)
        """
        try:
            domain = domain.encode('idna').decode('ascii')
        except Exception:
            pass

        base = self.rdapBaseUrl(domain)
        if not base:
            self.debug(f"No RDAP service known for {domain}")
            return None, None

        res = self.sf.fetchUrl(
            base.rstrip('/') + '/domain/' + domain,
            timeout=self.opts.get('_fetchtimeout', 30),
            useragent=self.opts.get('_useragent', "SpiderFoot"),
            headers={'Accept': 'application/rdap+json, application/json'}
        )

        if res['code'] == "404":
            self.debug(f"RDAP has no record for {domain}")
            return None, None

        if res['code'] != "200" or not res['content']:
            self.debug(f"Unexpected RDAP reply for {domain}: {res['code']}")
            return None, None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing RDAP response for {domain}: {e}")
            return None, None

        if not isinstance(data, dict) or data.get('objectClassName') != 'domain':
            return None, None

        registrar = None
        for entity in data.get('entities') or []:
            if not isinstance(entity, dict) or 'registrar' not in (entity.get('roles') or []):
                continue

            try:
                for prop in entity['vcardArray'][1]:
                    if prop[0] == 'fn' and prop[3]:
                        registrar = str(prop[3])
                        break
            except (KeyError, IndexError, TypeError):
                pass

            if registrar:
                break

        return res['content'], registrar

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventName.startswith("DOMAIN_NAME"):
            typ = "DOMAIN_WHOIS"
        elif eventName.startswith("NETBLOCK"):
            typ = "NETBLOCK_WHOIS"
        elif eventName.startswith("AFFILIATE_DOMAIN_NAME"):
            typ = "AFFILIATE_DOMAIN_WHOIS"
        elif eventName.startswith("CO_HOSTED_SITE_DOMAIN"):
            typ = "CO_HOSTED_SITE_DOMAIN_WHOIS"
        elif eventName == "SIMILARDOMAIN":
            typ = "SIMILARDOMAIN_WHOIS"
        else:
            self.error(f"Invalid event type: {eventName}")
            return

        data = None
        registrars = list()

        if eventName in ["NETBLOCK_OWNER", "NETBLOCKV6_OWNER"]:
            try:
                netblock = netaddr.IPNetwork(eventData)
            except Exception as e:
                self.error(f"Invalid netblock {eventData}: {e}")
                return

            ip = str(netblock[0])
            self.debug(f"Sending RDAP query for IP address: {ip}")

            try:
                # TODO: this should use the configured proxy
                r = ipwhois.IPWhois(ip)
                data = str(r.lookup_rdap(depth=1))
            except Exception as e:
                self.error(f"Unable to perform WHOIS query on {ip}: {e}")
        else:
            self.debug(f"Sending WHOIS query for domain: {eventData}")
            whoisdata = None
            try:
                whoisdata = whois.whois(eventData)
                data = str(whoisdata.text)
            except Exception as e:
                self.debug(f"Unable to perform WHOIS query on {eventData}: {e}")

            if whoisdata and data and len(data) >= 250:
                registrar = whoisdata.get('registrar')
                if isinstance(registrar, str):
                    registrar = [registrar]
                for r in registrar or []:
                    if r and isinstance(r, str) and r.strip() and r.strip() not in registrars:
                        registrars.append(r.strip())
            elif self.opts['rdap']:
                self.debug(f"No usable WHOIS answer for {eventData}, trying RDAP")
                rdap, registrar = self.queryRdap(eventData)
                if rdap:
                    data = rdap
                    if registrar:
                        registrars.append(registrar)

        if not data:
            self.error(f"No WHOIS record for {eventData}")
            return

        # This is likely to be an error about being throttled rather than real data
        if len(str(data)) < 250:
            self.error(f"WHOIS data ({len(data)} bytes) is smaller than 250 bytes. Throttling from WHOIS server is probably happening. Ignoring response.")
            return

        rawevt = SpiderFootEvent(typ, data, self.__name__, event)
        self.notifyListeners(rawevt)

        if eventName.startswith("DOMAIN_NAME"):
            for registrar in registrars:
                evt = SpiderFootEvent("DOMAIN_REGISTRAR", registrar, self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_whois class
