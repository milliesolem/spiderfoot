# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_customfeed
# Purpose:      Checks if an ASN, IP, hostname or domain is listed as malicious
#               in a user-supplied data feed.
#
# Author:       steve@binarypool.com
#
# Created:     11/11/2018
# Copyright:   (c) Steve Micallef, 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import ipaddress
import re
import urllib.parse

from netaddr import IPAddress, IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_customfeed(SpiderFootPlugin):

    meta = {
        'name': "Custom Threat Feed",
        'summary': "Check if a host/domain, netblock, ASN or IP is malicious according to your custom feed.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Reputation Systems"]
    }

    # Default options
    opts = {
        'checkaffiliates': True,
        'checkcohosts': True,
        'checknetblocks': True,
        'checksubnets': True,
        'url': "",
        'cacheperiod': 0
    }

    # Option descriptions
    optdescs = {
        'url': "The URL where the feed can be found. One entry per line: a host name or domain, an IPv4 or IPv6 address, "
        "a CIDR netblock or an ASN (AS15169 or 15169). URL lists (the URL's host is checked) and hosts files "
        "(0.0.0.0 bad.example.com) also work. Blank lines, comments and anything after '#' or ';' are ignored. "
        "Entries match exactly (case-insensitive); a listed domain also matches its sub-domains and a listed netblock "
        "the addresses inside it.",
        'checkaffiliates': "Apply checks to affiliates?",
        'checkcohosts': "Apply checks to sites found to be co-hosted on the target's IP?",
        'checknetblocks': "Report if any listed IPs or netblocks are found within owned netblocks?",
        'checksubnets': "Report if any listed IPs or netblocks are found within the target's subnets?",
        'cacheperiod': "Maximum age of data in hours before re-downloading. 0 to always download."
    }

    FEED_LABEL = "Custom Threat Data"

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    errorState = False
    feed = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.feed = None

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return [
            "INTERNET_NAME",
            "AFFILIATE_INTERNET_NAME",
            "CO_HOSTED_SITE",
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "AFFILIATE_IPADDR",
            "AFFILIATE_IPV6_ADDRESS",
            "NETBLOCK_OWNER",
            "NETBLOCKV6_OWNER",
            "NETBLOCK_MEMBER",
            "NETBLOCKV6_MEMBER",
            "BGP_AS_OWNER",
            "BGP_AS_MEMBER",
        ]

    # What events this module produces
    def producedEvents(self):
        return [
            "MALICIOUS_IPADDR",
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_COHOST",
            "MALICIOUS_NETBLOCK",
            "MALICIOUS_SUBNET",
            "MALICIOUS_ASN",
        ]

    # event type -> (kind of lookup, event type to report, option that must be enabled)
    EVENT_CHECKS = {
        'INTERNET_NAME': ('host', 'MALICIOUS_INTERNET_NAME', None),
        'AFFILIATE_INTERNET_NAME': ('host', 'MALICIOUS_AFFILIATE_INTERNET_NAME', 'checkaffiliates'),
        'CO_HOSTED_SITE': ('host', 'MALICIOUS_COHOST', 'checkcohosts'),
        'IP_ADDRESS': ('ip', 'MALICIOUS_IPADDR', None),
        'IPV6_ADDRESS': ('ip', 'MALICIOUS_IPADDR', None),
        'AFFILIATE_IPADDR': ('ip', 'MALICIOUS_AFFILIATE_IPADDR', 'checkaffiliates'),
        'AFFILIATE_IPV6_ADDRESS': ('ip', 'MALICIOUS_AFFILIATE_IPADDR', 'checkaffiliates'),
        'NETBLOCK_OWNER': ('netblock', 'MALICIOUS_NETBLOCK', 'checknetblocks'),
        'NETBLOCKV6_OWNER': ('netblock', 'MALICIOUS_NETBLOCK', 'checknetblocks'),
        'NETBLOCK_MEMBER': ('netblock', 'MALICIOUS_SUBNET', 'checksubnets'),
        'NETBLOCKV6_MEMBER': ('netblock', 'MALICIOUS_SUBNET', 'checksubnets'),
        'BGP_AS_OWNER': ('asn', 'MALICIOUS_ASN', None),
        'BGP_AS_MEMBER': ('asn', 'MALICIOUS_ASN', None),
    }

    def retrieveFeed(self):
        """Download (or load from cache) and parse the feed, once per scan.

        Returns:
            dict: parsed feed, see parseFeed(), or None on failure
        """
        if self.feed is not None:
            return self.feed

        url = self.opts['url']
        cacheperiod = self.opts.get('cacheperiod', 0)
        cacheLabel = f"sfmal__customfeed_{url}"

        # sf.cacheGet() treats 0 hours as "never expires", the opposite of
        # this option, so the cache is only consulted for a positive period.
        content = None
        if cacheperiod:
            content = self.sf.cacheGet(cacheLabel, cacheperiod)

        if content is None:
            res = self.sf.fetchUrl(url, timeout=self.opts['_fetchtimeout'], useragent=self.opts['_useragent'])

            if not res:
                self.error(f"Unable to fetch custom feed {self.sf.removeUrlCreds(url)}: invalid URL")
                self.errorState = True
                return None

            if res['code'] != "200":
                self.error(f"Unexpected HTTP response code {res['code']} fetching custom feed {self.sf.removeUrlCreds(url)}")
                self.errorState = True
                return None

            if not res['content']:
                self.error(f"Received no content from custom feed {self.sf.removeUrlCreds(url)}")
                self.errorState = True
                return None

            content = res['content']

            if cacheperiod:
                self.sf.cachePut(cacheLabel, content)

        self.feed = self.parseFeed(content)
        self.debug(f"Custom feed holds {len(self.feed['hosts'])} hosts, {len(self.feed['ips'])} IPs, "
                   f"{len(self.feed['networks'])} netblocks and {len(self.feed['asns'])} ASNs")
        if self.feed['ignored']:
            self.debug(f"Ignoring URLs on {len(self.feed['ignored'])} multi-tenant host(s) in the custom feed: "
                       f"{', '.join(sorted(self.feed['ignored']))}")

        return self.feed

    def parseFeed(self, content):
        """Parse a plaintext feed of one host, IP, netblock or ASN per line.

        URL lists (the URL's host is used) and hosts files ("0.0.0.0 bad.example.com")
        are understood too. A URL on a multi-tenant host (docs.google.com,
        github.com, bit.ly, ...) is one tenant's content and says nothing
        about the host, so that host goes to 'ignored' instead; the same host
        listed on its own line is still an entry.

        Args:
            content (str): feed content

        Returns:
            dict: sets of 'hosts', 'ips' (IPv6 compressed), 'asns' (digits only) and
            'ignored' (multi-tenant hosts of URLs), list of 'networks'
        """
        feed = {'hosts': set(), 'ips': set(), 'networks': list(), 'asns': set(), 'ignored': set()}

        if not content:
            return feed

        for line in content.splitlines():
            line = line.strip()
            if not line or line[0] in '#;' or line.startswith('//'):
                continue

            first = line.split()[0]
            if '://' in first:
                try:
                    host = urllib.parse.urlsplit(first).hostname
                except ValueError:
                    continue
                if host and SpiderFootHelpers.isMultiTenantHost(host):
                    feed['ignored'].add(host)
                elif host:
                    self.addEntry(feed, host)
                continue

            entry = re.split(r'[#;]', line, maxsplit=1)[0].strip().lower()
            tokens = [token for token in re.split(r'[\s,]+', entry) if token]
            if not tokens:
                continue

            if len(tokens) > 1 and self.isSinkhole(tokens[0]):
                # hosts file: the address is a sinkhole, the names after it are the entries
                for host in tokens[1:]:
                    if '.' in host and not self.isSinkhole(host):
                        self.addEntry(feed, host)
                continue

            self.addEntry(feed, tokens[0])

        return feed

    @staticmethod
    def isSinkhole(value):
        """Check for the unroutable addresses hosts files point names at (0.0.0.0, 127.0.0.1, ::1, ...).

        Args:
            value (str): first field of a feed line

        Returns:
            bool: the field is an unspecified, loopback, link-local, multicast or reserved address
        """
        try:
            ip = ipaddress.ip_address(value.split('%')[0])
        except ValueError:
            return False
        return ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved

    def addEntry(self, feed, entry):
        entry = entry.lower()

        if re.match(r'^(as)?[0-9]+$', entry):
            feed['asns'].add(entry[2:] if entry.startswith('as') else entry)
        elif '/' in entry:
            try:
                net = IPNetwork(entry)
            except Exception:
                self.debug(f"Skipping invalid netblock in custom feed: {entry}")
                return
            feed['networks'].append(net)
        elif self.sf.validIP(entry):
            feed['ips'].add(entry)
        elif self.sf.validIP6(entry):
            feed['ips'].add(str(IPAddress(entry)))
        else:
            feed['hosts'].add(entry.rstrip('.'))

    def matchHost(self, feed, host):
        host = host.lower().rstrip('.')
        candidates = [host]

        # A listed domain covers its sub-domains, down to the registrable domain.
        domain = self.sf.hostDomain(host, self.opts.get('_internettlds'))
        if domain and host != domain and host.endswith(f".{domain}"):
            labels = host.split('.')
            for i in range(1, len(labels)):
                parent = '.'.join(labels[i:])
                candidates.append(parent)
                if parent == domain:
                    break

        return any(candidate in feed['hosts'] for candidate in candidates)

    def matchIP(self, feed, ip):
        try:
            addr = IPAddress(ip)
        except Exception:
            return False

        if str(addr) in feed['ips']:
            return True

        return any(addr.version == net.version and addr in net for net in feed['networks'])

    def matchNetblock(self, feed, netblock):
        try:
            target = IPNetwork(netblock)
        except Exception:
            return False

        for ip in feed['ips']:
            addr = IPAddress(ip)
            if addr.version == target.version and addr in target:
                return True

        for net in feed['networks']:
            if net.version == target.version and net.first <= target.last and target.first <= net.last:
                return True

        return False

    def matchASN(self, feed, asn):
        asn = str(asn).strip().lower()
        if asn.startswith('as'):
            asn = asn[2:]
        return asn in feed['asns']

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if self.opts['url'] == "":
            self.error("You enabled sfp_customfeed but defined no custom feed URL!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName not in self.EVENT_CHECKS:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        kind, evtType, option = self.EVENT_CHECKS[eventName]

        if option and not self.opts.get(option, False):
            return

        feed = self.retrieveFeed()

        if not feed:
            return

        self.debug(f"Checking maliciousness of {eventData} ({kind}) with {self.FEED_LABEL}")

        if kind == 'host':
            found = self.matchHost(feed, eventData)
        elif kind == 'ip':
            found = self.matchIP(feed, eventData)
        elif kind == 'netblock':
            found = self.matchNetblock(feed, eventData)
        else:
            found = self.matchASN(feed, eventData)

        if not found:
            return

        self.debug(f"{eventData} found in {self.FEED_LABEL}")

        # The feed URL may carry an API key; keep it out of the stored event.
        text = f"{self.FEED_LABEL} [{eventData}]\n<SFURL>{self.sf.removeUrlCreds(self.opts['url'])}</SFURL>"
        evt = SpiderFootEvent(evtType, text, self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_customfeed class
