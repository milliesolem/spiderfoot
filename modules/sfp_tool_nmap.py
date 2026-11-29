# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_tool_nmap
# Purpose:      SpiderFoot plug-in for using nmap to perform OS fingerprinting.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     03/05/2020
# Copyright:   (c) Steve Micallef 2020
# Licence:     MIT
# -------------------------------------------------------------------------------

import os.path
import re
from subprocess import PIPE, Popen, TimeoutExpired

import netaddr
from netaddr import IPAddress, IPNetwork

from spiderfoot import SpiderFootEvent, SpiderFootPlugin, SpiderFootHelpers


class sfp_tool_nmap(SpiderFootPlugin):

    meta = {
        'name': "Tool - Nmap",
        'summary': "Identify what Operating System might be used.",
        'flags': ["tool", "slow", "invasive"],
        'useCases': ["Footprint", "Investigate"],
        'categories': ["Crawling and Scanning"],
        'toolDetails': {
            'name': "Nmap",
            'description': "Nmap (\"Network Mapper\") is a free and open source utility for network discovery and security auditing.\n"
            "Nmap uses raw IP packets in novel ways to determine what hosts are available on the network, "
            "what services (application name and version) those hosts are offering, "
            "what operating systems (and OS versions) they are running, "
            "what type of packet filters/firewalls are in use, and dozens of other characteristics.\n",
            'website': "https://nmap.org/",
            'repository': "https://svn.nmap.org/nmap"
        },
    }

    # Default options
    opts = {
        'nmappath': "",
        'netblockscan': True,
        'netblockscanmax': 24
    }

    # Option descriptions
    optdescs = {
        'nmappath': "Path to the where the nmap binary lives. Must be set.",
        'netblockscan': "Port scan all IPs within identified owned netblocks?",
        'netblockscanmax': "Maximum netblock/subnet size to scan IPs within (CIDR value, 24 = /24, 16 = /16, etc.)"
    }

    results = None
    errorState = False

    # "Nmap scan report for <ip>" or "Nmap scan report for <name> (<ip>)",
    # see Target::NameIP() and output.cc in nmap.
    REPORT_HEADER = re.compile(r"^Nmap scan report for (?:(\S+) \((\S+)\)|(\S+))")

    # Printed by nmap when it has no reliable, exact OS match for a host.
    UNRELIABLE_MARKERS = ["No exact OS matches for host", "OSScan results may be unreliable",
                          "Too many fingerprints match this host"]

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.__dataSource__ = "Target Network"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['IP_ADDRESS', 'NETBLOCK_OWNER']

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["OPERATING_SYSTEM", "IP_ADDRESS"]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if srcModuleName == "sfp_tool_nmap":
            self.debug("Skipping event from myself.")
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if not self.opts['nmappath']:
            self.error("You enabled sfp_tool_nmap but did not set a path to the tool!")
            self.errorState = True
            return

        # Normalize path
        if self.opts['nmappath'].endswith('nmap') and not os.path.isdir(self.opts['nmappath']):
            exe = self.opts['nmappath']
        elif self.opts['nmappath'].endswith('/'):
            exe = self.opts['nmappath'] + "nmap"
        elif os.path.isdir(self.opts['nmappath']):
            exe = os.path.join(self.opts['nmappath'], "nmap")
        else:
            self.error("Could not recognize your nmap path configuration.")
            self.errorState = True
            return

        # If tool is not found, abort
        if not os.path.isfile(exe):
            self.error("File does not exist: " + exe)
            self.errorState = True
            return

        # Only ever hand nmap a dotted-quad IP address or CIDR netblock.
        # sf.validIP() also accepts inet_aton() forms such as "127.1" or
        # "1.2.3.4 junk", which nmap would read as other hosts or options.
        if not self.strictIPv4(eventData, netblock=(eventName == "NETBLOCK_OWNER")):
            self.error("Invalid input, refusing to run.")
            return

        if not SpiderFootHelpers.sanitiseInput(eventData, extra=['/']):
            self.error("Invalid input, refusing to run.")
            return

        if eventName == "NETBLOCK_OWNER":
            if not self.opts['netblockscan']:
                self.debug(f"Netblock scanning disabled, skipping {eventData}")
                return

            try:
                net = IPNetwork(eventData)
            except Exception as e:
                self.error(f"Strange netblock identified, unable to parse: {eventData} ({e})")
                return

            if net.prefixlen < self.opts['netblockscanmax']:
                self.debug(f"Skipping port scanning of {eventData}, too big.")
                return

        # Don't look up stuff twice, check IP == IP here
        if eventData in self.results:
            self.debug(f"Skipping {eventData} as already scanned.")
            return

        # Might be a subnet within a subnet or IP within a subnet
        for addr in self.results:
            if IPNetwork(eventData) in IPNetwork(addr):
                self.debug(f"Skipping {eventData} as already within a scanned range.")
                return

        self.results[eventData] = True

        try:
            p = Popen([exe, "-O", "--osscan-limit", eventData], stdout=PIPE, stderr=PIPE)
        except OSError as e:
            self.error(f"Unable to run Nmap: {e}")
            self.errorState = True
            return

        try:
            stdout, stderr = p.communicate(input=None, timeout=self.scanTimeout(eventData))
        except TimeoutExpired:
            p.kill()
            p.communicate()
            self.debug(f"Timed out waiting for Nmap to finish on {eventData}")
            return

        if p.returncode != 0:
            err = stderr.decode('utf-8', errors='replace').strip() if stderr else ''
            self.error(f"Unable to read Nmap content: {err}")
            # OS detection needs raw sockets; no later scan can succeed either.
            if "requires root privileges" in err:
                self.errorState = True
            return

        content = stdout.decode('utf-8', errors='replace') if stdout else ''
        if not content:
            self.debug("No content from Nmap to parse.")
            return

        for addr, report in self.parseReports(content):
            if any(marker in report for marker in self.UNRELIABLE_MARKERS):
                self.debug(f"Couldn't reliably detect the OS for {addr}")
                continue

            opsys = None
            for line in report.split('\n'):
                if line.startswith("OS details:"):
                    opsys = line.split(":", 1)[1].strip()
                    break

            if not opsys:
                continue

            if eventName == "IP_ADDRESS":
                if addr != eventData:
                    self.debug(f"Ignoring report for {addr} while scanning {eventData}")
                    continue
                evt = SpiderFootEvent("OPERATING_SYSTEM", opsys, self.__name__, event)
                self.notifyListeners(evt)
                continue

            try:
                if IPAddress(addr) not in IPNetwork(eventData):
                    continue
            except BaseException:
                continue

            ipevent = SpiderFootEvent("IP_ADDRESS", addr, self.__name__, event)
            self.notifyListeners(ipevent)

            evt = SpiderFootEvent("OPERATING_SYSTEM", opsys, self.__name__, ipevent)
            self.notifyListeners(evt)

    @staticmethod
    def strictIPv4(value, netblock=False):
        """Check for a dotted-quad IPv4 address, or a dotted-quad/prefix netblock.

        Args:
            value (str): IP address or netblock
            netblock (bool): expect a netblock rather than an address

        Returns:
            bool: value is safe to pass to nmap
        """
        if not isinstance(value, str):
            return False

        addr, slash, prefix = value.partition('/')
        if netblock != bool(slash):
            return False

        if slash and not (prefix.isdigit() and len(prefix) <= 2 and int(prefix) <= 32):
            return False

        if not addr:
            return False

        return netaddr.valid_ipv4(addr, flags=netaddr.INET_PTON)

    def scanTimeout(self, target):
        """Seconds to allow for OS detection of an IP address or netblock.

        Args:
            target (str): IP address or netblock

        Returns:
            int: timeout
        """
        try:
            return 300 + 30 * IPNetwork(target).size
        except BaseException:
            return 300

    def parseReports(self, content):
        """Split normal nmap output into one report per scanned host.

        Args:
            content (str): nmap output

        Returns:
            list: (IP address, report text) tuples
        """
        reports = []
        addr = None
        lines = []

        for line in content.split('\n') + [None]:
            m = self.REPORT_HEADER.match(line) if line is not None else None
            if line is None or m or (line.startswith("OS detection performed") or line.startswith("Nmap done")):
                if addr:
                    reports.append((addr, '\n'.join(lines)))
                addr = None
                lines = []
                if m:
                    addr = m.group(2) or m.group(3)
                continue

            if addr:
                lines.append(line)

        return reports

# End of sfp_tool_nmap class
