# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_tool_onesixtyone
# Purpose:     SpiderFoot plug-in for using the onesixtyone tool.
#              Tool: https://github.com/trailofbits/onesixtyone
#
# Author:      <steve@binarypool.com>
#
# Created:     2022-04-02
# Copyright:   (c) Steve Micallef 2022
# Licence:     MIT
# -------------------------------------------------------------------------------

import os
import re
import tempfile
import netaddr
from netaddr import IPAddress, IPNetwork
from subprocess import PIPE, Popen, TimeoutExpired

from spiderfoot import SpiderFootPlugin, SpiderFootEvent, SpiderFootHelpers


class sfp_tool_onesixtyone(SpiderFootPlugin):

    meta = {
        "name": "Tool - onesixtyone",
        "summary": "Fast scanner to find publicly exposed SNMP services.",
        "flags": ["tool"],
        "useCases": ["Footprint", "Investigate"],
        "categories": ["Crawling and Scanning"],
        "toolDetails": {
            "name": "onesixtyone",
            "description": "onesixtyone is a fast scanner for finding publicly exposed SNMP services.",
            "website": "https://github.com/trailofbits/onesixtyone",
            "repository": "https://github.com/trailofbits/onesixtyone"
        }
    }

    opts = {
        'onesixtyone_path': '',
        'communities': '1234,2read,4changes,CISCO,IBM,OrigEquipMfr,SNMP,SUN,access,admin,agent,all,cisco,community,default,enable,field,guest,hello,ibm,manager,mngt,monitor,netman,network,none,openview,pass,password,private,proxy,public,read,read-only,read-write,root,router,secret,security,snmp,snmpd,solaris,sun,switch,system,tech,test,world,write',
        'netblockscan': True,
        'netblockscanmax': 24
    }

    optdescs = {
        'onesixtyone_path': "The path to your onesixtyone binary. Must be set.",
        'communities': "Comma-separated list of SNMP communities to try.",
        'netblockscan': "Scan all IPs within identified owned netblocks?",
        'netblockscanmax': "Maximum netblock/subnet size to scan IPs within (CIDR value, 24 = /24, 16 = /16, etc.)"
    }

    results = None
    errorState = False
    communitiesFile = None

    # A reply is logged as "<ip> [<community>] <sysDescr.0>" (onesixtyone.c,
    # receive_snmp / parse_snmp_response). Other lines ("Scanning N hosts",
    # "<ip> ICMP unreach received", decode errors) are not open SNMP services.
    RESULT_LINE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}) \[(.*?)\] ?(.*)$")

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = dict()
        self.errorState = False
        self.__dataSource__ = "Target Website"

        for opt in userOpts.keys():
            self.opts[opt] = userOpts[opt]

        # Write communities to file for use later on
        try:
            fd, self.communitiesFile = tempfile.mkstemp("communities")
            with os.fdopen(fd, "w") as f:
                for community in self.opts['communities'].split(","):
                    if community.strip():
                        f.write(community.strip() + "\n")
        except BaseException as e:
            self.error(f"Unable to write communities file ({self.communitiesFile}): {e}")
            self.errorState = True

    def watchedEvents(self):
        return ['IP_ADDRESS', 'NETBLOCK_OWNER']

    def producedEvents(self):
        return [
            'UDP_PORT_OPEN_INFO',
            'UDP_PORT_OPEN',
            'IP_ADDRESS'
        ]

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if srcModuleName == "sfp_tool_onesixtyone":
            self.debug("Skipping event from myself.")
            return

        if not self.opts['onesixtyone_path']:
            self.error("You enabled sfp_tool_onesixtyone but did not set a path to the tool!")
            self.errorState = True
            return

        exe = self.opts['onesixtyone_path']
        if self.opts['onesixtyone_path'].endswith('/'):
            exe = f"{exe}onesixtyone"

        if not os.path.isfile(exe):
            self.error(f"File does not exist: {exe}")
            self.errorState = True
            return

        if not SpiderFootHelpers.sanitiseInput(eventData, extra=['/']):
            self.debug("Invalid input, skipping.")
            return

        # Only a dotted-quad address or netblock: sf.validIP() and IPNetwork()
        # also take inet_aton() forms such as "127.1", which onesixtyone
        # resolves to a different address than IPNetwork() does.
        if not self.strictIPv4(eventData, netblock=(eventName == "NETBLOCK_OWNER")):
            self.debug(f"Invalid input, skipping {eventData}.")
            return

        if eventName == "NETBLOCK_OWNER" and not self.opts['netblockscan']:
            self.debug(f"Netblock scanning disabled, skipping {eventData}")
            return

        try:
            net = IPNetwork(eventData)
        except BaseException as e:
            self.error(f"Strange netblock identified, unable to parse: {eventData} ({e})")
            return

        if net.version != 4:
            self.debug(f"onesixtyone only supports IPv4, skipping {eventData}")
            return

        if eventName == "NETBLOCK_OWNER" and net.prefixlen < self.opts['netblockscanmax']:
            self.debug(f"Skipping scanning of {eventData}, too big.")
            return

        # Don't look up stuff twice, check IP == IP here
        if eventData in self.results:
            self.debug(f"Skipping {eventData} as already scanned.")
            return

        # Might be a subnet within a subnet or IP within a subnet
        for addr in self.results:
            if net in IPNetwork(addr):
                self.debug(f"Skipping {eventData} as already within a scanned range.")
                return

        self.results[eventData] = True

        # onesixtyone takes an address or address/netmask and sends one
        # request per host and community, 10ms apart, then waits 5 seconds.
        communities = len([c for c in self.opts['communities'].split(",") if c.strip()])
        timeout = 60 + int(net.size * max(communities, 1) * 0.02)

        args = [
            exe,
            "-c",
            self.communitiesFile,
            eventData
        ]
        try:
            p = Popen(args, stdout=PIPE, stderr=PIPE)
        except OSError as e:
            self.error(f"Unable to run onesixtyone: {e}")
            self.errorState = True
            return

        try:
            out, stderr = p.communicate(input=None, timeout=timeout)
        except TimeoutExpired:
            p.kill()
            p.communicate()
            self.debug(f"Timed out waiting for onesixtyone to finish on {eventData}")
            return

        stdout = out.decode('utf-8', errors='replace') if out else ''

        if p.returncode != 0:
            self.error(f"Unable to read onesixtyone output\nstderr: {stderr}\nstdout: {stdout}")
            return

        if not stdout:
            self.debug(f"onesixtyone returned no output for {eventData}")
            return

        ports = dict()
        for result in stdout.split("\n"):
            result = result.strip()
            m = self.RESULT_LINE.match(result)
            if not m:
                continue

            addr = m.group(1)
            try:
                if IPAddress(addr) not in net:
                    self.debug(f"Ignoring reply from {addr} while scanning {eventData}")
                    continue
            except BaseException:
                continue

            if addr not in ports:
                srcevent = event
                if addr != eventData:
                    srcevent = SpiderFootEvent("IP_ADDRESS", addr, self.__name__, event)
                    self.notifyListeners(srcevent)

                ports[addr] = SpiderFootEvent('UDP_PORT_OPEN', f"{addr}:161", self.__name__, srcevent)
                self.notifyListeners(ports[addr])

            e = SpiderFootEvent("UDP_PORT_OPEN_INFO", result, self.__name__, ports[addr])
            self.notifyListeners(e)

    @staticmethod
    def strictIPv4(value, netblock=False):
        """Check for a dotted-quad IPv4 address, or a dotted-quad/prefix netblock.

        Args:
            value (str): IP address or netblock
            netblock (bool): expect a netblock rather than an address

        Returns:
            bool: value is safe to pass to onesixtyone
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

    def finish(self):
        if self.communitiesFile and os.path.isfile(self.communitiesFile):
            try:
                os.remove(self.communitiesFile)
            except OSError as e:
                self.debug(f"Unable to remove {self.communitiesFile}: {e}")

# End of sfp_tool_onesixtyone class
