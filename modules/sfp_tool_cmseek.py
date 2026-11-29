# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_tool_cmseek
# Purpose:      SpiderFoot plug-in for using the 'CMSeeK' tool.
#               Tool: https://github.com/Tuhinshubhra/CMSeeK
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     16/12/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import io
import json
import os.path
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired

from spiderfoot import SpiderFootEvent, SpiderFootPlugin, SpiderFootHelpers


class sfp_tool_cmseek(SpiderFootPlugin):

    meta = {
        'name': "Tool - CMSeeK",
        'summary': "Identify what Content Management System (CMS) might be used.",
        'flags': ["tool"],
        'useCases': ["Footprint", "Investigate"],
        'categories': ["Content Analysis"],
        'toolDetails': {
            'name': "CMSeeK",
            'description': "CMSeek is a tool that is used to extract Content Management System(CMS) details of a website.",
            'website': 'https://github.com/Tuhinshubhra/CMSeeK',
            'repository': 'https://github.com/Tuhinshubhra/CMSeeK'
        },
    }

    # Default options
    opts = {
        'pythonpath': "python3",
        'cmseekpath': ""
    }

    # Option descriptions
    optdescs = {
        'pythonpath': "Path to Python 3 interpreter to use for CMSeeK. If just 'python3' then it must be in your PATH.",
        'cmseekpath': "Path to the where the cmseek.py file lives. Must be set."
    }

    results = None
    errorState = False

    # CMSeeK stores the version under cms_version, except in its WordPress
    # and Joomla deep scans (deepscans/wp, deepscans/joom).
    VERSION_KEYS = ['cms_version', 'wp_version', 'joomla_version']

    # cms.json is updated in place, so keys from an earlier scan of the same
    # site survive. Read the version key that belongs to the detected cms_id.
    CMS_VERSION_KEYS = {
        'wp': ['wp_version', 'cms_version'],
        'joom': ['joomla_version', 'cms_version'],
    }

    # Printed when CMSeeK gives up on a site. cms.json is then left over from
    # any earlier scan of the same site, so it must not be read.
    FAILURE_MARKERS = [b"CMS Detection failed", b"Aborting CMSeek", b"Aborting detection"]

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.__dataSource__ = "Target Website"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['INTERNET_NAME']

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["WEBSERVER_TECHNOLOGY"]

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

        if not self.opts['cmseekpath']:
            self.error("You enabled sfp_tool_cmseek but did not set a path to the tool!")
            self.errorState = True
            return

        # Normalize path
        if self.opts['cmseekpath'].endswith('cmseek.py'):
            exe = self.opts['cmseekpath']
            resultpath = self.opts['cmseekpath'].split("cmseek.py")[0] + "/Result"
        elif self.opts['cmseekpath'].endswith('/'):
            exe = self.opts['cmseekpath'] + "cmseek.py"
            resultpath = self.opts['cmseekpath'] + "Result"
        else:
            exe = self.opts['cmseekpath'] + "/cmseek.py"
            resultpath = self.opts['cmseekpath'] + "/Result"

        # If tool is not found, abort
        if not os.path.isfile(exe):
            self.error(f"File does not exist: {exe}")
            self.errorState = True
            return

        # Sanitize domain name.
        if not SpiderFootHelpers.sanitiseInput(eventData):
            self.error("Invalid input, refusing to run.")
            return

        args = [
            self.opts['pythonpath'],
            exe,
            '--follow-redirect',
            '--batch',
            '-u',
            eventData
        ]
        try:
            p = Popen(args, stdin=DEVNULL, stdout=PIPE, stderr=PIPE)
        except OSError as e:
            self.error(f"Unable to run CMSeeK: {e}")
            self.errorState = True
            return

        try:
            stdout, stderr = p.communicate(input=None, timeout=300)
        except TimeoutExpired:
            p.kill()
            p.communicate()
            self.debug(f"Timed out waiting for CMSeeK to finish on {eventData}")
            return

        if p.returncode != 0:
            self.error(f"Unable to read CMSeeK output\nstderr: {stderr}\nstdout: {stdout}")
            return

        for marker in self.FAILURE_MARKERS:
            if marker in stdout:
                self.debug(f"Could not detect the CMS for {eventData}")
                return

        # CMSeeK writes its reports to its own directory when it can,
        # otherwise to the directory it was started from.
        log_path = None
        for resultdir in [resultpath, os.path.join(os.getcwd(), "Result")]:
            candidate = os.path.join(resultdir, eventData, "cms.json")
            if os.path.isfile(candidate):
                log_path = candidate
                break

        if not log_path:
            self.error(f"File does not exist: {resultpath}/{eventData}/cms.json")
            return

        try:
            with io.open(log_path, encoding='utf-8') as f:
                j = json.loads(f.read())
        except Exception as e:
            self.error(f"Could not parse CMSeeK output file {log_path} as JSON: {e}")
            return

        if not isinstance(j, dict):
            self.error(f"Unexpected content in CMSeeK output file {log_path}")
            return

        cms_name = j.get('cms_name')

        if not cms_name:
            return

        cms_id = j.get('cms_id')
        if cms_id in self.CMS_VERSION_KEYS:
            version_keys = self.CMS_VERSION_KEYS[cms_id]
        elif cms_id:
            version_keys = ['cms_version']
        else:
            version_keys = self.VERSION_KEYS

        cms_version = None
        for key in version_keys:
            value = j.get(key)
            if value and isinstance(value, str) and value != '0':
                cms_version = value
                break

        software = ' '.join(filter(None, [cms_name, cms_version]))

        if not software:
            return

        evt = SpiderFootEvent("WEBSERVER_TECHNOLOGY", software, self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_tool_cmseek class
