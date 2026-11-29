# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_tool_nbtscan
# Purpose:     SpiderFoot plug-in for using the nbtscan tool.
#              Tool: https://github.com/resurrecting-open-source-projects/nbtscan
#
# Author:      <steve@binarypool.com>
#
# Created:     2022-04-02
# Copyright:   (c) Steve Micallef 2022
# Licence:     MIT
# -------------------------------------------------------------------------------

import os.path
import re
import netaddr
from netaddr import IPAddress, IPNetwork
from subprocess import PIPE, Popen, TimeoutExpired

from spiderfoot import SpiderFootEvent, SpiderFootPlugin, SpiderFootHelpers


class sfp_tool_nbtscan(SpiderFootPlugin):

    meta = {
        "name": "Tool - nbtscan",
        "summary": "Scans for open NETBIOS nameservers on your target's network.",
        "flags": ["tool", "slow"],
        "useCases": ["Footprint", "Investigate"],
        "categories": ["Crawling and Scanning"],
        "toolDetails": {
                "name": "nbtscan",
                "description": "nbtscan is a tool that scans for open NETBIOS nameservers "
                               "on a local or remote TCP/IP network, and this is a first "
                               "step in finding of open shares. It is based on the functionality "
                               "of the standard Windows tool nbtstat, but it operates on a range "
                               "of addresses instead of just one. This module expects the "
                               "nbtscan packaged by Debian, Ubuntu and Kali.",
                "website": "https://github.com/resurrecting-open-source-projects/nbtscan",
                "repository": "https://github.com/resurrecting-open-source-projects/nbtscan"
        }
    }

    opts = {
        'nbtscan_path': '',
        'netblockscan': True,
        'netblockscanmax': 24
    }

    optdescs = {
        'nbtscan_path': "The path to your nbtscan binary",
        'netblockscan': "Scan all IPs within identified owned netblocks?",
        'netblockscanmax': "Maximum netblock/subnet size to scan IPs within (CIDR value, 24 = /24, 16 = /16, etc.)"
    }

    results = None
    errorState = False

    # Each responding host starts a "NetBIOS Name Table for Host <ip>:" block
    # in `nbtscan -v` output (src/nbtscan.c, v_print_hostinfo).
    TABLE_HEADER = re.compile(r"^NetBIOS Name Table for Host (\d{1,3}(?:\.\d{1,3}){3}):")

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = dict()
        self.errorState = False
        self.__dataSource__ = "Target Website"

        for opt in userOpts.keys():
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['IP_ADDRESS', 'NETBLOCK_OWNER']

    def producedEvents(self):
        return ['UDP_PORT_OPEN', 'UDP_PORT_OPEN_INFO', 'IP_ADDRESS']

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        timeout = 10

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if srcModuleName == "sfp_tool_nbtscan":
            self.debug("Skipping event from myself.")
            return

        if not self.opts['nbtscan_path']:
            self.error("You enabled sfp_tool_nbtscan but did not set a path to the tool!")
            self.errorState = True
            return

        exe = self.opts['nbtscan_path']
        if self.opts['nbtscan_path'].endswith('/'):
            exe = f"{exe}nbtscan"

        if not os.path.isfile(exe):
            self.error(f"File does not exist: {exe}")
            self.errorState = True
            return

        if not SpiderFootHelpers.sanitiseInput(eventData, extra=['/']):
            self.debug("Invalid input, skipping.")
            return

        # Only a dotted-quad address or netblock: sf.validIP() also takes
        # inet_aton() forms such as "127.1", which nbtscan reads differently,
        # and anything else would make IPNetwork() below raise.
        if not self.strictIPv4(eventData, netblock=(eventName == "NETBLOCK_OWNER")):
            self.debug(f"Invalid input, skipping {eventData}.")
            return

        if eventName == "NETBLOCK_OWNER" and not self.opts['netblockscan']:
            self.debug(f"Netblock scanning disabled, skipping {eventData}")
            return

        try:
            if eventName == "NETBLOCK_OWNER":
                net = IPNetwork(eventData)
                if net.prefixlen < self.opts['netblockscanmax']:
                    self.debug(f"Skipping scanning of {eventData}, too big.")
                    return
                timeout = timeout * net.size
        except BaseException as e:
            self.error(f"Strange netblock identified, unable to parse: {eventData} ({e})")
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

        args = [
            exe,
            "-v",
            eventData
        ]

        try:
            p = Popen(args, stdout=PIPE, stderr=PIPE)
        except OSError as e:
            self.error(f"Unable to run nbtscan: {e}")
            self.errorState = True
            return

        try:
            out, stderr = p.communicate(input=None, timeout=timeout)
        except TimeoutExpired:
            p.kill()
            p.communicate()
            self.debug(f"Timed out waiting for nbtscan to finish on {eventData}")
            return

        if p.returncode != 0:
            self.error(f"Unable to read nbtscan output\nstderr: {stderr}\nstdout: {out}")
            return

        stdout = out.decode('utf-8', errors='replace') if out else ''
        if not stdout:
            self.debug(f"nbtscan returned no output for {eventData}")
            return

        for addr, info in self.parseNameTables(stdout):
            srcEvent = event
            if eventName == "NETBLOCK_OWNER":
                try:
                    if IPAddress(addr) not in IPNetwork(eventData):
                        self.debug(f"Ignoring reply from {addr}, outside {eventData}")
                        continue
                except BaseException:
                    continue
                srcEvent = SpiderFootEvent("IP_ADDRESS", addr, self.__name__, event)
                self.notifyListeners(srcEvent)
            elif addr != eventData:
                self.debug(f"Ignoring reply from {addr} while scanning {eventData}")
                continue

            evt = SpiderFootEvent('UDP_PORT_OPEN', f"{addr}:137", self.__name__, srcEvent)
            self.notifyListeners(evt)

            evt = SpiderFootEvent('UDP_PORT_OPEN_INFO', info, self.__name__, evt)
            self.notifyListeners(evt)

    @staticmethod
    def strictIPv4(value, netblock=False):
        """Check for a dotted-quad IPv4 address, or a dotted-quad/prefix netblock.

        Args:
            value (str): IP address or netblock
            netblock (bool): expect a netblock rather than an address

        Returns:
            bool: value is safe to pass to nbtscan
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

    def parseNameTables(self, stdout):
        """Split `nbtscan -v` output into one name table per responding host.

        Args:
            stdout (str): nbtscan output

        Returns:
            list: (IP address, name table text) tuples
        """
        tables = []
        addr = None
        lines = []

        for row in stdout.split("\n") + [None]:
            m = self.TABLE_HEADER.match(row) if row is not None else None
            if row is None or m:
                if addr and lines:
                    # Drop the separator printed after each table
                    while lines and set(lines[-1]) == {'-'}:
                        lines.pop()
                    tables.append((addr, "\n".join(lines) + "\n"))
                addr = m.group(1) if m else None
                lines = [row.rstrip()] if m else []
                continue

            if addr is None or not row.strip():
                continue

            lines.append(row.rstrip())

        return tables

# End of sfp_tool_nbtscan class
