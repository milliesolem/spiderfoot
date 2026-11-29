# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_tool_testsslsh
# Purpose:     SpiderFoot plug-in for using the testssl.sh tool.
#              Tool: https://github.com/testssl/testssl.sh
#
# Author:      <steve@binarypool.com>
#
# Created:     2022-04-02
# Copyright:   (c) Steve Micallef 2022
# Licence:     MIT
# -------------------------------------------------------------------------------

import os
import json
import tempfile
from netaddr import IPNetwork
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired

from spiderfoot import SpiderFootPlugin, SpiderFootEvent, SpiderFootHelpers


class sfp_tool_testsslsh(SpiderFootPlugin):

    meta = {
        'name': "Tool - testssl.sh",
        'summary': "Identify various TLS/SSL weaknesses, including Heartbleed, CRIME and ROBOT.",
        'flags': ["tool"],
        'useCases': ["Footprint", "Investigate"],
        'categories': ["Crawling and Scanning"],
        'toolDetails': {
            'name': "testssl.sh",
            'description': "testssl.sh is a free command line tool which checks "
                           "a server's service on any port for the support of "
                           "TLS/SSL ciphers, protocols as well as some "
                           "cryptographic flaws.",
            'website': "https://testssl.sh",
            'repository': "https://github.com/testssl/testssl.sh"
        },
    }

    opts = {
        'testsslsh_path': '',
        'netblockscan': True,
        'netblockscanmax': 24,
        'mincve': 'LOW'
    }

    optdescs = {
        'testsslsh_path': "Path to your testssl.sh executable. Must be set.",
        'netblockscan': "Test all IPs within identified owned netblocks?",
        'netblockscanmax': "Maximum netblock/subnet size to test IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'mincve': "Only report CVEs equal to or higher than this level, must be either LOW, MEDIUM, HIGH or CRITICAL."
    }

    results = None
    errorState = False

    SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

    # testssl.sh 3.x exits with 1+n when a scan finished with n ambiguous
    # results or errors (the JSON report is still complete), and with
    # 242-255 on fatal errors (see EXIT STATUS in doc/testssl.1.md).
    ERR_FATAL = 242
    ERR_CONNECT = 246

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = dict()
        self.errorState = False
        self.__dataSource__ = "Target Website"

        for opt in userOpts.keys():
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['INTERNET_NAME', 'IP_ADDRESS', 'NETBLOCK_OWNER']

    def producedEvents(self):
        return [
            'VULNERABILITY_CVE_CRITICAL',
            'VULNERABILITY_CVE_HIGH',
            'VULNERABILITY_CVE_MEDIUM',
            'VULNERABILITY_CVE_LOW',
            'VULNERABILITY_GENERAL',
            'IP_ADDRESS'
        ]

    def runTool(self, exe, target):
        """Run testssl.sh against one target and return its JSON findings.

        Args:
            exe (str): path to testssl.sh
            target (str): host name or IP address

        Returns:
            list: findings, or None if the scan failed
        """
        # testssl.sh refuses to overwrite a non-empty file, an empty one is fine.
        fd, fname = tempfile.mkstemp("testssl.json")
        os.close(fd)

        args = [
            exe,
            "-U",
            "--warnings",
            "batch",
            "--connect-timeout",
            "5",
            "--openssl-timeout",
            "5",
            "--severity",
            self.opts['mincve'].upper().strip(),
            "--jsonfile",
            fname,
            target
        ]

        try:
            try:
                p = Popen(args, stdin=DEVNULL, stdout=PIPE, stderr=PIPE)
            except OSError as e:
                self.error(f"Unable to run testssl.sh: {e}")
                self.errorState = True
                return None

            try:
                out, err = p.communicate(input=None, timeout=300)
            except TimeoutExpired:
                p.kill()
                p.communicate()
                self.debug(f"Timed out waiting for testssl.sh to finish on {target}")
                return None

            stdout = out.decode('utf-8', errors='replace')
            stderr = err.decode('utf-8', errors='replace')

            if p.returncode >= self.ERR_FATAL or p.returncode < 0:
                if p.returncode == self.ERR_CONNECT or "Unable to open a socket" in stdout:
                    self.debug(f"Unable to read testssl.sh output for {target}: Unable to connect")
                else:
                    self.error(f"Unable to read testssl.sh output for {target}: exit code {p.returncode}\nstderr: {stderr}")
                return None

            if p.returncode != 0:
                self.debug(f"testssl.sh reported {p.returncode} ambiguous result(s) for {target}")

            try:
                with open(fname, "r", encoding="utf-8", errors="replace") as f:
                    result_json = json.loads(f.read())
            except (OSError, ValueError) as e:
                self.error(f"Could not parse testssl.sh output as JSON: {e}\nstderr: {stderr}\nstdout: {stdout}")
                return None
        finally:
            if os.path.exists(fname):
                os.unlink(fname)

        if not isinstance(result_json, list):
            self.error(f"Unexpected testssl.sh output for {target}")
            return None

        return result_json

    def findings(self, result_json):
        """Keep the findings worth reporting.

        Args:
            result_json (list): testssl.sh flat JSON findings

        Returns:
            list: findings at LOW severity or above that are not a pass
        """
        ret = list()
        for result in result_json:
            if not isinstance(result, dict):
                continue

            if str(result.get('finding', '')).startswith("not vulnerable"):
                continue

            # WARN and FATAL are scan problems (always written), INFO and OK are passes.
            if result.get('severity') not in self.SEVERITIES:
                continue

            if not result.get('id'):
                continue

            ret.append(result)
        return ret

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if srcModuleName == "sfp_tool_testsslsh":
            self.debug("Skipping event from myself.")
            return

        if not self.opts['testsslsh_path']:
            self.error("You enabled sfp_tool_testsslsh but did not set a path to the tool!")
            self.errorState = True
            return

        if self.opts['mincve'].upper().strip() not in self.SEVERITIES:
            self.error("Invalid CVE threshold configuration. Must be CRITICAL, HIGH, MEDIUM or LOW.")
            self.errorState = True
            return

        exe = self.opts['testsslsh_path']
        if self.opts['testsslsh_path'].endswith('/'):
            exe = f"{exe}testssl.sh"

        if not os.path.isfile(exe):
            self.error(f"File does not exist: {exe}")
            self.errorState = True
            return

        if not SpiderFootHelpers.sanitiseInput(eventData, extra=['/']):
            self.debug("Invalid input, skipping.")
            return

        targets = list()
        if eventName == "NETBLOCK_OWNER":
            # testssl.sh takes one host per run, never a CIDR range.
            if not self.opts['netblockscan']:
                self.debug(f"Skipping netblock {eventData}, netblock scanning is disabled.")
                return

            try:
                net = IPNetwork(eventData)
                if net.prefixlen < self.opts['netblockscanmax']:
                    self.debug("Skipping scanning of " + eventData + ", too big.")
                    return
                for addr in net.iter_hosts():
                    targets.append(str(addr))
            except BaseException as e:
                self.error(f"Strange netblock identified, unable to parse: {eventData} ({e})")
                return

        # Don't look up stuff twice, check IP == IP here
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

        # If we weren't passed a netblock, this will be empty
        if not targets:
            targets.append(eventData)

        for target in targets:
            if self.checkForStop():
                return

            # A host of this netblock may already have been tested on its own,
            # or as part of an identical netblock reported by another module.
            if target in self.results:
                self.debug(f"Skipping {target} as already scanned.")
                continue

            self.results[target] = True

            result_json = self.runTool(exe, target)
            if not result_json:
                self.debug(f"testssl.sh returned no output for {target}")
                continue

            findings = self.findings(result_json)
            if not findings:
                continue

            pevent = event
            # For netblocks, report the IP address that has the
            # vulnerabilities so that the findings are more meaningful.
            if eventName == 'NETBLOCK_OWNER':
                pevent = SpiderFootEvent("IP_ADDRESS", target, self.__name__, event)
                self.notifyListeners(pevent)

            cves = list()
            for result in findings:
                if result.get('cve'):
                    for cve in result['cve'].split():
                        if cve in cves:
                            continue
                        cves.append(cve)
                        etype, cvetext = self.sf.cveInfo(cve)
                        evt = SpiderFootEvent(etype, cvetext, self.__name__, pevent)
                        self.notifyListeners(evt)
                else:
                    if result['id'] in cves:
                        continue
                    cves.append(result['id'])
                    evt = SpiderFootEvent("VULNERABILITY_GENERAL", f"{result['id']} ({result.get('finding')})", self.__name__, pevent)
                    self.notifyListeners(evt)

# End of sfp_tool_testsslsh class
