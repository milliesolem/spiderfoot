# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_errors
# Purpose:      Identify common error messages in content like SQL errors, etc.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     18/01/2015
# Copyright:   (c) Steve Micallef 2015
# Licence:     MIT
# -------------------------------------------------------------------------------

import re

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

# Originally taken from Google Dorks on exploit-db.com, extended with the
# messages current PHP, database drivers and frameworks print.
regexps = dict({
    "PHP Error": ["PHP parse error", "PHP warning", "PHP error",
                  "unexpected T_VARIABLE", "warning: failed opening", "include_path=",
                  # PHP 7/8 with display_errors: "<b>Warning</b>:  Undefined variable $x in <b>/var/www/index.php</b> on line <b>3</b>"
                  r"\b(?:Warning|Notice|Deprecated|Fatal error|Parse error)(?:</b>)?:\s+.{0,300}?\s+in\s+(?:<b>)?[^\s<>]+\.(?:php|inc)(?:</b>)?(?::\d+)?\s+on\s+line\s+(?:<b>)?\d+",
                  r"PHP (?:Fatal error|Parse error|Warning|Notice|Deprecated):"],
    "Generic Error": ["Internal Server Error", "Incorrect syntax"],
    "Oracle Error": [r"ORA-\d+", "TNS:.?no listen"],
    "ASP Error": ["NET_SessionId", r"Server Error in '[^']*' Application"],
    "MySQL Error": [r"mysql_query\(", r"mysql_connect\(", r"mysqli?_sql_exception",
                    "You have an error in your SQL syntax", r"Warning: mysqli?_"],
    "PostgreSQL Error": [r"pg_(?:query|exec|connect)\(\)", r"PSQLException", r"PG::\w+Error",
                         r"ERROR:\s+syntax error at or near", r"psycopg2?\.errors?\."],
    "MSSQL Error": ["Unclosed quotation mark after the character string",
                    r"Microsoft OLE DB Provider for (?:SQL Server|ODBC Drivers)", r"\[SQL Server\]"],
    "SQLite Error": [r"SQLite3?::", r"sqlite3\.OperationalError", r"SQLITE_ERROR"],
    "ODBC Error": [r"\[ODBC SQL"],
    "Python Error": [r"Traceback \(most recent call last\):"],
    "Java Error": [r"\bjava\.(?:lang|io|sql|util)\.[A-Za-z]+(?:Exception|Error)\b",
                   r"\bat (?:[a-z_$][\w$]*\.)+[\w$<>]+\([\w$]+\.java:\d+\)"]
})

# Compile once; matching is case insensitive as before.
compiled = {grp: [re.compile(regex, re.IGNORECASE) for regex in regexList] for grp, regexList in regexps.items()}


class sfp_errors(SpiderFootPlugin):

    meta = {
        'name': "Error String Extractor",
        'summary': "Identify common error messages in content like SQL errors, etc.",
        'flags': [],
        'useCases': ["Footprint", "Passive"],
        'categories': ["Content Analysis"]
    }

    # Default options
    opts = {}

    # Option descriptions
    optdescs = {
        # For each option in opts you should have a key/value pair here
        # describing it. It will end up in the UI to explain the option
        # to the end-user.
    }

    # Target
    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.__dataSource__ = "Target Website"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    # * = be notified about all events.
    def watchedEvents(self):
        return ["TARGET_WEB_CONTENT"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["ERROR_MESSAGE"]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        # We only want web content from the target
        if srcModuleName != "sfp_spider":
            return

        eventSource = event.actualSource

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventSource not in list(self.results.keys()):
            self.results[eventSource] = list()

        # We only want web content for pages on the target site
        if not self.getTarget().matches(self.sf.urlFQDN(eventSource)):
            self.debug("Not collecting web content information for external sites.")
            return

        for regexpGrp, patterns in compiled.items():
            if regexpGrp in self.results[eventSource]:
                continue

            for pat in patterns:
                if pat.search(eventData):
                    self.info(f"Matched {regexpGrp} in content from {eventSource}")
                    self.results[eventSource] = self.results[eventSource] + [regexpGrp]
                    evt = SpiderFootEvent("ERROR_MESSAGE", regexpGrp,
                                          self.__name__, event)
                    self.notifyListeners(evt)
                    break

# End of sfp_errors class
