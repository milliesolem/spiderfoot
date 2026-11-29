# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_tool_whatweb
# Purpose:     SpiderFoot plug-in for using the 'WhatWeb' tool.
#              Tool: https://github.com/urbanadventurer/WhatWeb
#
# Author:      <bcoles@gmail.com>
#
# Created:     2019-08-31
# Copyright:   (c) bcoles 2019
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import os.path
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired

from spiderfoot import SpiderFootEvent, SpiderFootPlugin, SpiderFootHelpers


class sfp_tool_whatweb(SpiderFootPlugin):

    meta = {
        'name': "Tool - WhatWeb",
        'summary': "Identify what software is in use on the specified website.",
        'flags': ["tool"],
        'useCases': ["Footprint", "Investigate"],
        'categories': ["Content Analysis"],
        'toolDetails': {
            'name': "WhatWeb",
            'description': "WhatWeb identifies websites. Its goal is to answer the question, \"What is that Website?\". "
            "WhatWeb recognises web technologies including content management systems (CMS), "
            "blogging platforms, statistic/analytics packages, JavaScript libraries, web servers, and embedded devices. "
            "WhatWeb has over 1800 plugins, each to recognise something different. "
            "WhatWeb also identifies version numbers, email addresses, account IDs, web framework modules, SQL errors, and more.",
            'website': 'https://morningstarsecurity.com/research/whatweb',
            'repository': 'https://github.com/urbanadventurer/WhatWeb'
        },
    }

    # Default options
    opts = {
        'aggression': 1,
        'ruby_path': 'ruby',
        'whatweb_path': ''
    }

    # Option descriptions
    optdescs = {
        'aggression': 'Set WhatWeb aggression level: 1 (stealthy, one request), 3 (aggressive) or 4 (heavy).',
        'ruby_path': "Path to Ruby interpreter to use for WhatWeb. If just 'ruby' then it must be in your $PATH.",
        'whatweb_path': "Path to the whatweb executable file. Must be set."
    }

    results = None
    errorState = False

    # Plugins that describe the page or its headers rather than software.
    blacklist = [
        'Country', 'IP',
        'Script', 'Title',
        'HTTPServer', 'RedirectLocation', 'UncommonHeaders', 'Via-Proxy', 'Cookies', 'HttpOnly',
        'Strict-Transport-Security', 'x-hacker', 'x-machine', 'x-pingback', 'X-Backend', 'X-Cache',
        'X-UA-Compatible', 'X-Powered-By', 'X-Forwarded-For', 'X-Frame-Options', 'X-XSS-Protection',
        'Email', 'Meta-Author', 'PasswordField', 'Frame', 'HTML5', 'Open-Graph-Protocol',
        'Content-Language', 'Meta-Refresh-Redirect', 'Allow', 'Access-Control-Allow-Methods',
        'MetaGenerator', 'MetaPoweredBy', 'Meta-Geo', 'Content-Security-Policy', 'Modern-Security-Headers',
        'WWW-Authenticate', 'X-Host', 'Object', 'Index-Of', 'robots_txt'
    ]

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.__dataSource__ = "Target Website"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['INTERNET_NAME']

    def producedEvents(self):
        return ['RAW_RIR_DATA', 'WEBSERVER_BANNER', 'WEBSERVER_TECHNOLOGY']

    def aggressionLevel(self):
        """WhatWeb accepts aggression levels 1, 3 and 4 only.

        Returns:
            int: aggression level to pass to WhatWeb
        """
        try:
            aggression = int(self.opts['aggression'])
        except Exception:
            return 1

        if aggression >= 4:
            return 4
        if aggression == 3:
            return 3
        # Level 2 is not implemented and makes WhatWeb exit without scanning.
        return 1

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if eventData in self.results:
            self.debug("Skipping " + eventData + " as already scanned.")
            return

        self.results[eventData] = True

        if not self.opts['whatweb_path']:
            self.error("You enabled sfp_tool_whatweb but did not set a path to the tool!")
            self.errorState = True
            return

        exe = self.opts['whatweb_path']
        if self.opts['whatweb_path'].endswith('/'):
            exe = exe + 'whatweb'

        # If tool is not found, abort
        if not os.path.isfile(exe):
            self.error("File does not exist: " + exe)
            self.errorState = True
            return

        # Sanitize domain name.
        if not SpiderFootHelpers.sanitiseInput(eventData):
            self.error("Invalid input, refusing to run.")
            return

        # Run WhatWeb
        args = [
            self.opts['ruby_path'],
            exe,
            "--quiet",
            "--aggression=" + str(self.aggressionLevel()),
            "--log-json=/dev/stdout",
            "--user-agent=Mozilla/5.0",
            "--follow-redirect=never",
            eventData
        ]
        try:
            p = Popen(args, stdin=DEVNULL, stdout=PIPE, stderr=PIPE)
        except OSError as e:
            self.error(f"Unable to run WhatWeb: {e}")
            self.errorState = True
            return

        try:
            out, err = p.communicate(input=None, timeout=300)
        except TimeoutExpired:
            p.kill()
            p.communicate()
            self.debug(f"Timed out waiting for WhatWeb to finish against {eventData}")
            return

        stdout = out.decode('utf-8', errors='replace')
        stderr = err.decode('utf-8', errors='replace')

        if p.returncode != 0:
            self.error("Unable to read WhatWeb output.")
            self.debug(f"Error running WhatWeb: {stderr}, {stdout}")
            return

        if not stdout.strip():
            self.debug(f"WhatWeb returned no output for {eventData}")
            if stderr:
                self.debug(f"WhatWeb stderr: {stderr}")
            return

        try:
            result_json = json.loads(stdout)
        except ValueError as e:
            self.error(f"Couldn't parse the JSON output of WhatWeb: {e}")
            return

        if not isinstance(result_json, list):
            self.error(f"Unexpected WhatWeb output for {eventData}")
            return

        if len(result_json) == 0:
            # Unreachable targets are reported on stderr and logged as "[ ]".
            self.debug(f"WhatWeb found nothing on {eventData}: {stderr}")
            return

        reported = list()

        def report(etype, value):
            if not value or not isinstance(value, str) or (etype, value) in reported:
                return
            reported.append((etype, value))
            evt = SpiderFootEvent(etype, value, self.__name__, event)
            self.notifyListeners(evt)

        for result in result_json:
            if not isinstance(result, dict):
                continue

            plugin_matches = result.get('plugins')

            if not plugin_matches or not isinstance(plugin_matches, dict):
                continue

            for header, etype in [('HTTPServer', 'WEBSERVER_BANNER'), ('X-Powered-By', 'WEBSERVER_TECHNOLOGY')]:
                match = plugin_matches.get(header)
                if not isinstance(match, dict):
                    continue
                strings = match.get('string') or []
                if isinstance(strings, str):
                    strings = [strings]
                for w in strings:
                    report(etype, w)

            for plugin in plugin_matches:
                if plugin in self.blacklist:
                    continue
                report('WEBSERVER_TECHNOLOGY', plugin)

        if reported:
            evt = SpiderFootEvent('RAW_RIR_DATA', json.dumps(result_json), self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_tool_whatweb class
