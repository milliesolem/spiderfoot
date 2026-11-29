# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_tool_nuclei
# Purpose:      SpiderFoot plug-in for using the 'Nuclei' tool.
#               Tool: https://github.com/projectdiscovery/nuclei
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     2022-04-02
# Copyright:   (c) Steve Micallef 2022
# Licence:     MIT
# -------------------------------------------------------------------------------

import os
import re
import json
from urllib.parse import urlparse
from netaddr import IPAddress, IPNetwork
from subprocess import Popen, PIPE, TimeoutExpired

from spiderfoot import SpiderFootPlugin, SpiderFootEvent, SpiderFootHelpers


class sfp_tool_nuclei(SpiderFootPlugin):

    meta = {
        "name": "Tool - Nuclei",
        "summary": "Fast and customisable vulnerability scanner.",
        "flags": [
            "tool",
            "slow",
            "invasive"
        ],
        "useCases": ["Footprint", "Investigate"],
        "categories": ["Crawling and Scanning"],
        "toolDetails": {
            "name": "Nuclei",
            "description": "Fast and customisable vulnerability scanner based on simple YAML based DSL. "
            "This module needs Nuclei v3.0.4 or later.",
            "website": "https://docs.projectdiscovery.io/opensource/nuclei/overview",
            "repository": "https://github.com/projectdiscovery/nuclei"
        }
    }

    # Default options
    opts = {
        "nuclei_path": "",
        "template_path": "",
        'netblockscan': True,
        'netblockscanmax': 24
    }

    # Option descriptions
    optdescs = {
        'nuclei_path': "The path to your nuclei binary. Must be set.",
        'template_path': "The path to your nuclei templates. Must be set.",
        'netblockscan': "Check all IPs within identified owned netblocks?",
        'netblockscanmax': "Maximum netblock/subnet size to scan IPs within (CIDR value, 24 = /24, 16 = /16, etc.)"
    }

    # Target
    results = None
    errorState = False

    CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in userOpts.keys():
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["INTERNET_NAME", "IP_ADDRESS", "NETBLOCK_OWNER"]

    def producedEvents(self):
        return [
            "VULNERABILITY_CVE_CRITICAL",
            "VULNERABILITY_CVE_HIGH",
            "VULNERABILITY_CVE_MEDIUM",
            "VULNERABILITY_CVE_LOW",
            "INTERNET_NAME",
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "AFFILIATE_INTERNET_NAME",
            "AFFILIATE_IPADDR",
            "AFFILIATE_IPV6_ADDRESS",
            "VULNERABILITY_GENERAL",
            "WEBSERVER_TECHNOLOGY"
        ]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if srcModuleName == "sfp_tool_nuclei":
            return

        if not self.opts['nuclei_path'] or not self.opts['template_path']:
            self.error("You enabled sfp_tool_nuclei but did not set a path to the tool and/or templates!")
            self.errorState = True
            return

        exe = self.opts['nuclei_path']
        if self.opts['nuclei_path'].endswith('/'):
            exe = f"{exe}nuclei"

        if not os.path.isfile(exe):
            self.error(f"File does not exist: {exe}")
            self.errorState = True
            return

        if not SpiderFootHelpers.sanitiseInput(eventData, extra=['/']):
            self.debug("Invalid input, skipping.")
            return

        if eventName == "NETBLOCK_OWNER":
            if not self.opts['netblockscan']:
                self.debug(f"Netblock scanning disabled, skipping {eventData}")
                return

            try:
                net = IPNetwork(eventData)
            except BaseException as e:
                self.error(f"Strange netblock identified, unable to parse: {eventData} ({e})")
                return

            if net.prefixlen < self.opts['netblockscanmax']:
                self.debug(f"Skipping scanning of {eventData}, too big.")
                return

        # Don't look up stuff twice
        if eventData in self.results:
            self.debug(f"Skipping {eventData} as already scanned.")
            return

        if eventName != "INTERNET_NAME":
            # Might be a subnet within a subnet or IP within a subnet
            for addr in self.results:
                try:
                    if IPNetwork(eventData) in IPNetwork(addr):
                        self.debug(f"Skipping {eventData} as already within a scanned range.")
                        return
                except BaseException:
                    # self.results will also contain hostnames
                    continue

        self.results[eventData] = True

        timeout = 240
        target = eventData
        if eventName == "NETBLOCK_OWNER":
            # List each host on stdin, so the timeout grows with the netblock.
            target = ""
            for addr in IPNetwork(eventData).iter_hosts():
                target += str(addr) + "\n"
                timeout += 240

        args = [
            exe,
            "-silent",
            "-jsonl",
            "-omit-raw",
            "-omit-template",
            "-concurrency",
            "100",
            "-retries",
            "1",
            "-t",
            self.opts["template_path"],
            "-no-interactsh",
            "-etags",
            "dos,fuzz,misc",
        ]
        try:
            p = Popen(args, stdin=PIPE, stdout=PIPE, stderr=PIPE)
        except OSError as e:
            self.error(f"Unable to run Nuclei: {e}")
            self.errorState = True
            return

        try:
            stdout, stderr = p.communicate(input=target.encode('utf-8'), timeout=timeout)
        except TimeoutExpired:
            p.kill()
            p.communicate()
            self.debug("Timed out waiting for Nuclei to finish")
            return

        if p.returncode != 0:
            self.error("Unable to read Nuclei content.")
            self.debug(f"Error running Nuclei: {stderr}, {stdout}")
            return

        content = stdout.decode('utf-8', errors='replace') if stdout else ''
        if not content:
            return

        hosts = dict()
        for line in content.split("\n"):
            line = line.strip()
            if not line:
                continue

            try:
                data = json.loads(line)
            except ValueError as e:
                self.debug(f"Skipping a line of Nuclei output that is not JSON ({e}): {line[:200]}")
                continue

            if not isinstance(data, dict) or not data.get('template-id'):
                continue

            # With -matcher-status nuclei also reports templates that did not match
            if data.get('matcher-status') is False:
                continue

            info = data.get('info') if isinstance(data.get('info'), dict) else {}

            srcevent = event
            host = self.resultHost(data)
            if host and host != eventData:
                if host not in hosts:
                    srctype = self.hostEventType(host, eventName, eventData)
                    if not srctype:
                        self.debug(f"Ignoring Nuclei result for {host}, outside {eventData}")
                        continue
                    hosts[host] = SpiderFootEvent(srctype, host, self.__name__, event)
                    self.notifyListeners(hosts[host])
                srcevent = hosts[host]

            cves = self.resultCves(data, info)
            if cves:
                for cve in cves:
                    etype, cvetext = self.sf.cveInfo(cve)
                    e = SpiderFootEvent(etype, cvetext, self.__name__, srcevent)
                    self.notifyListeners(e)
                continue

            severity = str(info.get('severity') or 'unknown').lower()

            # Informational templates only count as technology fingerprints
            # when a named matcher says what was found.
            if severity == "info" and not data.get('matcher-name'):
                continue

            etype = "WEBSERVER_TECHNOLOGY" if severity == "info" else "VULNERABILITY_GENERAL"

            datatext = f"Template: {info.get('name') or data['template-id']}({data['template-id']})\n"
            if data.get('matcher-name'):
                datatext += f"Matcher: {data['matcher-name']}\n"
            if etype == "VULNERABILITY_GENERAL":
                datatext += f"Severity: {severity}\n"
            datatext += f"Matched at: {data.get('matched-at') or host or eventData}\n"

            reference = info.get('reference')
            if isinstance(reference, str):
                reference = [reference]
            if isinstance(reference, list) and reference and reference[0]:
                datatext += f"Reference: <SFURL>{reference[0]}</SFURL>"

            evt = SpiderFootEvent(etype, datatext.rstrip("\n"), self.__name__, srcevent)
            self.notifyListeners(evt)

    def hostEventType(self, host, eventName, eventData):
        """Event type for a host a Nuclei result is about, other than the one scanned.

        Netblock scans only report addresses inside the netblock. Anything
        else (an HTTP redirect, for instance, puts the redirected host in
        "host") is only an in-scope entity when it matches the target, so a
        third-party host never becomes a new target for invasive modules.

        Args:
            host (str): host name or IP address from the result
            eventName (str): type of the event that was scanned
            eventData (str): the IP address, netblock or host name scanned

        Returns:
            str: event type, or None to ignore the result
        """
        if self.sf.validIP(host) or self.sf.validIP6(host):
            if eventName == "NETBLOCK_OWNER":
                try:
                    if IPAddress(host) not in IPNetwork(eventData):
                        return None
                except BaseException:
                    return None
                return "IP_ADDRESS"

            ipv6 = self.sf.validIP6(host)
            if self.getTarget().matches(host):
                return "IPV6_ADDRESS" if ipv6 else "IP_ADDRESS"
            return "AFFILIATE_IPV6_ADDRESS" if ipv6 else "AFFILIATE_IPADDR"

        if self.getTarget().matches(host, includeChildren=True):
            return "INTERNET_NAME"

        return "AFFILIATE_INTERNET_NAME"

    def resultHost(self, data):
        """Extract the host name or IP address a Nuclei result is about.

        Nuclei v3 reports the bare host in "host"; older releases put a URL
        there. "matched-at" is a URL, host:port or a host depending on the
        protocol of the template.

        Args:
            data (dict): one JSON line of Nuclei output

        Returns:
            str: host name or IP address, or None
        """
        for value in [data.get('host'), data.get('matched-at')]:
            if not value or not isinstance(value, str):
                continue

            value = value.strip()
            if "://" in value:
                host = urlparse(value).hostname
            elif value.startswith("["):
                host = value[1:].split("]")[0]
            elif value.count(":") == 1:
                host = value.split(":")[0]
            else:
                host = value.split("/")[0]

            if host:
                return host.lower().rstrip(".")

        return None

    def resultCves(self, data, info):
        """CVE IDs a Nuclei result is about.

        Args:
            data (dict): one JSON line of Nuclei output
            info (dict): its "info" block

        Returns:
            list: upper case CVE IDs, without duplicates
        """
        candidates = []
        classification = info.get('classification')
        if isinstance(classification, dict):
            cveids = classification.get('cve-id')
            if isinstance(cveids, str):
                cveids = [cveids]
            if isinstance(cveids, list):
                candidates.extend(cveids)

        candidates.append(data.get('template-id'))

        cves = list()
        for cve in candidates:
            if not isinstance(cve, str):
                continue
            cve = cve.strip().upper()
            if self.CVE_PATTERN.match(cve) and cve not in cves:
                cves.append(cve)

        return cves


# End of sfp_tool_nuclei class
