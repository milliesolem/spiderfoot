# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_tool_wappalyzer
# Purpose:      SpiderFoot plug-in for using the 'Wappalyzer' tool.
#               Tool: https://github.com/s0md3v/wappalyzer-next
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     2022-04-02
# Copyright:   (c) Steve Micallef 2022
# Licence:     MIT
# -------------------------------------------------------------------------------

import os
import json
from subprocess import DEVNULL, Popen, PIPE, TimeoutExpired

from spiderfoot import SpiderFootPlugin, SpiderFootEvent, SpiderFootHelpers


class sfp_tool_wappalyzer(SpiderFootPlugin):

    meta = {
        "name": "Tool - Wappalyzer",
        "summary": "Wappalyzer identifies technologies on websites.",
        "flags": ["tool"],
        "useCases": ["Footprint", "Investigate"],
        "categories": ["Content Analysis"],
        "toolDetails": {
            "name": "Wappalyzer (wappalyzer-next)",
            "description": "wappalyzer-next identifies technologies on websites, including content management systems, "
                           "ecommerce platforms, JavaScript frameworks, analytics tools and much more. It runs the "
                           "Wappalyzer browser extension and its fingerprints in headless Chromium, and replaces the "
                           "Wappalyzer command line tool, which is no longer published as open source.",
            "website": "https://github.com/s0md3v/wappalyzer-next",
            "repository": "https://github.com/s0md3v/wappalyzer-next"
        }
    }

    # Default options
    opts = {
        "wappalyzer_path": "",
        "scan_type": "full"
    }

    # Option descriptions
    optdescs = {
        "wappalyzer_path": "Path to the wappalyzer executable of wappalyzer-next (pipx install wappalyzer). Must be set.",
        "scan_type": "Scan type: 'full' runs the Wappalyzer extension in headless Chromium and is the most accurate "
                     "(needs 'playwright install chromium'), 'balanced' and 'fast' only send HTTP requests.",
    }

    SCAN_TYPES = ["fast", "balanced", "full"]

    # Target
    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in userOpts.keys():
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["INTERNET_NAME"]

    def producedEvents(self):
        return ["OPERATING_SYSTEM", "SOFTWARE_USED", "WEBSERVER_TECHNOLOGY"]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if not self.opts['wappalyzer_path']:
            self.error("You enabled sfp_tool_wappalyzer but did not set a path to the tool!")
            self.errorState = True
            return

        exe = self.opts['wappalyzer_path']
        if self.opts['wappalyzer_path'].endswith('/'):
            exe = f"{exe}wappalyzer"

        if exe.endswith('.js'):
            self.error("The Wappalyzer cli.js is no longer published or supported. "
                       "Install wappalyzer-next (pipx install wappalyzer) and set the path to its wappalyzer executable.")
            self.errorState = True
            return

        if not os.path.isfile(exe):
            self.error(f"File does not exist: {exe}")
            self.errorState = True
            return

        scan_type = str(self.opts['scan_type']).lower().strip()
        if scan_type not in self.SCAN_TYPES:
            self.error(f"Invalid scan type {self.opts['scan_type']}, must be one of {', '.join(self.SCAN_TYPES)}.")
            self.errorState = True
            return

        if not SpiderFootHelpers.sanitiseInput(eventData):
            self.debug("Invalid input, skipping.")
            return

        # Don't look up stuff twice
        if eventData in self.results:
            self.debug(f"Skipping {eventData} as already scanned.")
            return
        self.results[eventData] = True

        # -oJ - writes {"<url>": {"<technology>": {version, confidence,
        # categories, groups}}} to stdout; status lines go to stderr.
        args = [exe, "-i", f"https://{eventData}", "--scan-type", scan_type, "-oJ", "-"]
        try:
            p = Popen(args, stdin=DEVNULL, stdout=PIPE, stderr=PIPE)
        except OSError as e:
            self.error(f"Unable to run Wappalyzer: {e}")
            self.errorState = True
            return

        try:
            stdout, stderr = p.communicate(input=None, timeout=120)
        except TimeoutExpired:
            p.kill()
            p.communicate()
            self.debug(f"Timed out waiting for Wappalyzer to finish on {eventData}")
            return

        content = stdout.decode('utf-8', errors='replace')

        if p.returncode != 0:
            self.error("Unable to read Wappalyzer content.")
            self.error(f"Error running Wappalyzer: {stderr.decode('utf-8', errors='replace')}, {content}")
            return

        if not content.strip():
            self.debug(f"Wappalyzer returned no output for {eventData}")
            return

        try:
            data = json.loads(content)
        except ValueError as e:
            self.error(f"Couldn't parse the JSON output of Wappalyzer: {e}")
            self.error(f"Wappalyzer content: {content}")
            return

        if not isinstance(data, dict):
            self.error(f"Unexpected Wappalyzer content: {content}")
            return

        reported = list()
        for technologies in data.values():
            if not isinstance(technologies, dict):
                continue

            for name, info in technologies.items():
                if not name:
                    continue

                categories = list()
                if isinstance(info, dict):
                    for cat in info.get('categories') or []:
                        categories.append(cat.get('name') if isinstance(cat, dict) else cat)

                # One event per technology, however many categories it is in.
                if "Operating systems" in categories:
                    evt_type = "OPERATING_SYSTEM"
                elif "Web servers" in categories:
                    evt_type = "WEBSERVER_TECHNOLOGY"
                else:
                    evt_type = "SOFTWARE_USED"

                if (evt_type, name) in reported:
                    continue
                reported.append((evt_type, name))

                evt = SpiderFootEvent(evt_type, name, self.__name__, event)
                self.notifyListeners(evt)


# End of sfp_tool_wappalyzer class
