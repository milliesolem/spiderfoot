# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_tool_retirejs
# Purpose:      SpiderFoot plug-in for using the 'Retire.js' tool.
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
import tempfile
from urllib.parse import urlparse
from subprocess import Popen, PIPE, TimeoutExpired

from spiderfoot import SpiderFootPlugin, SpiderFootEvent


class sfp_tool_retirejs(SpiderFootPlugin):

    meta = {
        "name": "Tool - Retire.js",
        "summary": "Scanner detecting the use of JavaScript libraries with known vulnerabilities",
        "flags": ["tool"],
        "useCases": ["Footprint", "Investigate"],
        "categories": ["Content Analysis"],
        "toolDetails": {
            "name": "Retire.js",
            "description": "Scanner detecting the use of JavaScript libraries with known vulnerabilities. "
            "This module needs the retire command line tool (npm install -g retire).",
            "website": "https://retirejs.github.io/retire.js/",
            "repository": "https://github.com/RetireJS/retire.js"
        }
    }

    # Default options
    opts = {
        "retirejs_path": "",
    }

    # Option descriptions
    optdescs = {
        "retirejs_path": "Path to your retire binary. Must be set."
    }

    # Target
    results = None
    errorState = False

    # retire tries its filename rules (e.g. "jquery-(version)(.min)?.js")
    # before the file content, so keep the URL's file name when it is a
    # plain one; anything else is saved as lib.js.
    FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.js$", re.IGNORECASE)

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in userOpts.keys():
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["LINKED_URL_INTERNAL", "LINKED_URL_EXTERNAL"]

    def producedEvents(self):
        return [
            "VULNERABILITY_CVE_CRITICAL",
            "VULNERABILITY_CVE_HIGH",
            "VULNERABILITY_CVE_MEDIUM",
            "VULNERABILITY_CVE_LOW",
            "VULNERABILITY_GENERAL"
        ]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if not self.opts['retirejs_path']:
            self.error("You enabled sfp_tool_retirejs but did not set a path to the tool!")
            self.errorState = True
            return

        exe = self.opts['retirejs_path']
        if self.opts['retirejs_path'].endswith('/'):
            exe = f"{exe}retire"

        if not os.path.isfile(exe):
            self.error(f"File does not exist: {exe}")
            self.errorState = True
            return

        try:
            path = urlparse(eventData).path
        except ValueError:
            return

        if not path.lower().endswith(".js"):
            return

        # Don't look up stuff twice
        if eventData in self.results:
            self.debug(f"Skipping {eventData} as already scanned.")
            return
        self.results[eventData] = True

        res = self.sf.fetchUrl(
            eventData,
            timeout=self.opts["_fetchtimeout"],
            useragent=self.opts["_useragent"],
            disableContentEncoding=True
        )

        if not res or not res.get("content"):
            self.debug(f"Unable to fetch {eventData}")
            return

        if not str(res.get("code")).startswith("2"):
            self.debug(f"Unable to fetch {eventData}: HTTP {res.get('code')}")
            return

        content = res["content"]
        if isinstance(content, str):
            content = content.encode("utf-8")

        filename = path.rsplit("/", 1)[-1]
        if not self.FILENAME.match(filename):
            filename = "lib.js"

        # Store the javascript file being analyzed somewhere temporary
        with tempfile.TemporaryDirectory() as tmpdirname:
            with open(os.path.join(tmpdirname, filename), "wb") as f:
                f.write(content)

            output = self.runRetire(exe, tmpdirname)

        if output is None:
            return

        try:
            data = json.loads(output)
        except ValueError as e:
            self.error(f"Couldn't parse the JSON output of Retire.js: {e}")
            return

        if not isinstance(data, dict):
            self.error("Unexpected JSON output from Retire.js.")
            return

        for err in data.get("errors") or []:
            self.debug(f"Retire.js reported: {err}")

        reported = set()
        for item in data.get("data") or []:
            if not isinstance(item, dict):
                continue
            for result in item.get("results") or []:
                if not isinstance(result, dict):
                    continue
                component = result.get("component", "")
                version = result.get("version", "")
                for vuln in result.get("vulnerabilities") or []:
                    if not isinstance(vuln, dict):
                        continue
                    identifiers = vuln.get("identifiers") or {}
                    if not isinstance(identifiers, dict):
                        identifiers = {}
                    cves = identifiers.get("CVE") or []
                    if isinstance(cves, str):
                        cves = [cves]

                    if cves:
                        for cve in cves:
                            if cve in reported:
                                continue
                            reported.add(cve)
                            etype, cvetext = self.sf.cveInfo(cve)
                            evt = SpiderFootEvent(etype, cvetext, self.__name__, event)
                            self.notifyListeners(evt)
                        continue

                    summary = identifiers.get("summary") or identifiers.get("issue") or identifiers.get("githubID") \
                        or identifiers.get("bug") or "Vulnerable version"
                    text = f"{summary}\n"
                    library = " ".join(filter(None, [component, version]))
                    if library:
                        text += f"Component: {library}\n"
                    text += f"Severity: {vuln.get('severity', 'unknown')}"
                    info = vuln.get("info") or []
                    if isinstance(info, str):
                        info = [info]
                    if isinstance(info, list) and info and info[0]:
                        text += f"\nInfo: <SFURL>{info[0]}</SFURL>"

                    if text in reported:
                        continue
                    reported.add(text)

                    evt = SpiderFootEvent("VULNERABILITY_GENERAL", text, self.__name__, event)
                    self.notifyListeners(evt)

    def runRetire(self, exe, path):
        """Run Retire.js over the files in a directory.

        Args:
            exe (str): path to the retire command
            path (str): directory to scan

        Returns:
            str: JSON report, or None on failure
        """
        try:
            p = Popen(
                [exe, "--outputformat", "json", "--path", path],
                cwd=path,
                stdout=PIPE,
                stderr=PIPE,
            )
        except OSError as e:
            self.error(f"Unable to run Retire.js: {e}")
            self.errorState = True
            return None

        try:
            stdout, stderr = p.communicate(input=None, timeout=60)
        except TimeoutExpired:
            p.kill()
            p.communicate()
            self.debug("Timed out waiting for Retire.js to finish")
            return None

        # 13 (--exitwith default) means vulnerable libraries were found
        if p.returncode not in [0, 13]:
            self.error("Unable to read Retire.js content.")
            self.debug(f"Error running Retire.js: {stderr} - {stdout}")
            return None

        if not stdout:
            self.debug("Retire.js returned no output")
            return None

        return stdout.decode("utf-8", errors="replace")

# End of sfp_tool_retirejs class
