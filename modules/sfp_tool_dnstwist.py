# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_tool_dnstwist
# Purpose:      SpiderFoot plug-in for using the 'dnstwist' tool.
#               Tool: https://github.com/elceef/dnstwist
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     12/11/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import os.path
from pathlib import Path
from shutil import which
from subprocess import PIPE, Popen, TimeoutExpired

from spiderfoot import SpiderFootEvent, SpiderFootPlugin, SpiderFootHelpers


class sfp_tool_dnstwist(SpiderFootPlugin):

    meta = {
        'name': "Tool - DNSTwist",
        'summary': "Identify bit-squatting, typo and other similar domains to the target using a local DNSTwist installation.",
        'flags': ["tool"],
        'useCases': ["Footprint", "Investigate"],
        'categories': ["DNS"],
        'toolDetails': {
            'name': "DNSTwist",
            'description': "See what sort of trouble users can get in trying to type your domain name. "
            "Find lookalike domains that adversaries can use to attack you. "
            "Can detect typosquatters, phishing attacks, fraud, and brand impersonation. "
            "Useful as an additional source of targeted threat intelligence.",
            'website': 'https://github.com/elceef/dnstwist',
            'repository': 'https://github.com/elceef/dnstwist'
        },
    }

    # Default options
    opts = {
        'pythonpath': "python3",
        'dnstwistpath': "",
        'skipwildcards': True
    }

    # Option descriptions
    optdescs = {
        'pythonpath': "Path to Python interpreter to use for DNSTwist. If just 'python3' then it must be in your PATH.",
        'dnstwistpath': "Path to the where the dnstwist.py file (or the installed dnstwist command) lives. Optional if dnstwist is in your PATH.",
        'skipwildcards': "Skip TLDs and sub-TLDs that have wildcard DNS."
    }

    results = None
    similar = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.similar = self.tempStorage()
        self.errorState = False
        self.__dataSource__ = "DNS"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['DOMAIN_NAME']

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["SIMILARDOMAIN"]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData} as already scanned.")
            return

        self.results[eventData] = True

        # Sanitize domain name
        if not SpiderFootHelpers.sanitiseInput(eventData):
            self.error("Invalid input, refusing to run.")
            return

        dom = self.sf.domainKeyword(eventData, self.opts['_internettlds'])
        if not dom:
            self.error(f"Could not extract keyword from domain: {eventData}")
            return

        tld = eventData.split(dom + ".")[-1]
        # Check if the TLD has wildcards before testing
        if self.opts['skipwildcards'] and self.sf.checkDnsWildcard(tld):
            self.debug(f"Wildcard DNS detected on {eventData} TLD: {tld}")
            return

        cmd = self.toolCommand()
        if not cmd:
            self.errorState = True
            return

        try:
            p = Popen(cmd + ["--format", "json", "--registered", eventData], stdout=PIPE, stderr=PIPE)
        except OSError as e:
            self.error(f"Unable to run DNSTwist: {e}")
            self.errorState = True
            return

        try:
            stdout, stderr = p.communicate(input=None, timeout=300)
        except TimeoutExpired:
            p.kill()
            p.communicate()
            self.debug(f"Timed out waiting for DNSTwist to finish on {eventData}")
            return

        if p.returncode != 0:
            self.error("Unable to read DNSTwist content.")
            self.debug(f"Error running DNSTwist: {stderr.decode('utf-8', errors='replace')}, "
                       f"{stdout.decode('utf-8', errors='replace')}")
            return

        # dnstwist prints nothing at all when no permutation is registered.
        if not stdout or not stdout.strip():
            self.debug(f"DNSTwist found no registered similar domains for {eventData}")
            return

        try:
            j = json.loads(stdout)
        except ValueError as e:
            self.error(f"Couldn't parse the JSON output of DNSTwist: {e}")
            return

        if not isinstance(j, list):
            self.error("Unexpected JSON output from DNSTwist.")
            return

        for r in j:
            if not isinstance(r, dict):
                continue

            # dnstwist releases before 20201022 used 'domain-name'
            domain = r.get('domain') or r.get('domain-name')
            if not domain or not isinstance(domain, str):
                continue

            domain = domain.lower().rstrip('.')
            if domain in self.similar:
                continue

            # The scanned domain itself is listed too, as fuzzer "*original"
            # ("Original*" before 20201022). It is not always the scan target.
            if r.get('fuzzer') in ['*original', 'Original*'] or domain == eventData.lower().rstrip('.'):
                continue

            if self.getTarget().matches(domain, includeParents=True):
                continue

            self.similar[domain] = True
            evt = SpiderFootEvent("SIMILARDOMAIN", domain, self.__name__, event)
            self.notifyListeners(evt)

    def toolCommand(self):
        """Work out how to start dnstwist.

        Returns:
            list: command prefix, or None if dnstwist could not be found
        """
        path = self.opts['dnstwistpath']

        if path:
            if path.endswith('.py'):
                exe = path
            elif os.path.isdir(path):
                exe = os.path.join(path, "dnstwist.py")
            else:
                exe = path

            if not os.path.isfile(exe):
                self.error(f"File does not exist: {exe}")
                return None

            # A pip/apt installed 'dnstwist' command runs on its own
            if not exe.endswith('.py'):
                return [exe]

            return [self.opts['pythonpath'], exe]

        dnstwistLocation = which('dnstwist')
        if dnstwistLocation and Path(dnstwistLocation).is_file():
            return [dnstwistLocation]

        self.error("You enabled sfp_tool_dnstwist but did not set a path to the tool!")
        return None

# End of sfp_tool_dnstwist class
