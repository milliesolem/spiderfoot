# coding: utf-8
# -------------------------------------------------------------------------------
# Name:         sfp_names
# Purpose:      Identify human names in content fetched.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     24/03/2014
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
from urllib.parse import urlparse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin

# Latin letters with diacritics (Latin-1 Supplement and Latin Extended-A),
# so names such as "Çağla Şahin" or "Łukasz Kowalczyk" are found.
NAME_UPPER = "A-Z" + "".join(c for c in map(chr, range(0xC0, 0x180)) if c.isalpha() and c.isupper())
NAME_LOWER = "a-z" + "".join(c for c in map(chr, range(0xC0, 0x180)) if c.isalpha() and c.islower())

# Things that look (very vaguely) like "Firstname Lastname", allowing a
# middle initial between the two words.
NAME_RX = re.compile(r"([" + NAME_UPPER + r"][" + NAME_LOWER + r"]+)\s+.?.?\s?([" + NAME_UPPER + r"][" + NAME_LOWER + NAME_UPPER + r"\'\-]+)")

# Modules whose RAW_RIR_DATA holds profile or registration records, where a name
# is likely to be relevant to the target. RAW_RIR_DATA from anywhere else is ignored.
RAW_RIR_SOURCES = frozenset([
    "sfp_builtwith", "sfp_clearbit", "sfp_fullcontact", "sfp_github", "sfp_gravatar", "sfp_hunter",
    "sfp_jsonwhoiscom", "sfp_keybase", "sfp_opencorporates", "sfp_slideshare", "sfp_twitter",
])


class sfp_names(SpiderFootPlugin):

    meta = {
        'name': "Human Name Extractor",
        'summary': "Attempt to identify human names in fetched content.",
        'flags': ["errorprone"],
        'useCases': ["Footprint", "Passive"],
        'categories': ["Content Analysis"]
    }

    # Default options
    opts = {
        'algolimit': 75,
        'emailtoname': True,
        'filterjscss': True
    }

    # Option descriptions
    optdescs = {
        'algolimit': "A value between 0-100 to tune the sensitivity of the name finder. Less than 40 will give you a lot of junk, over 50 and you'll probably miss things but will have less false positives.",
        'emailtoname': "Convert e-mail addresses in the form of firstname.surname@target to names?",
        'filterjscss': "Filter out names that originated from CSS/JS content. Enabling this avoids detection of popular Javascript and web framework author names."
    }

    results = None
    d = None
    n = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.d = SpiderFootHelpers.dictionaryWordsFromWordlists()
        self.n = SpiderFootHelpers.humanNamesFromWordlists()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["TARGET_WEB_CONTENT", "EMAILADDR",
                "DOMAIN_WHOIS", "NETBLOCK_WHOIS",
                "RAW_RIR_DATA", "RAW_FILE_META_DATA"]

    # What events this module produces
    def producedEvents(self):
        return ["HUMAN_NAME"]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # If the source event is web content, check if the source URL was javascript
        # or CSS, in which case optionally ignore it.
        if eventName == "TARGET_WEB_CONTENT":
            url = event.actualSource
            if url and self.opts['filterjscss']:
                try:
                    path = urlparse(url).path.lower()
                except ValueError:
                    path = url.lower()
                if path.endswith((".js", ".mjs", ".css")):
                    self.debug("Ignoring web content from CSS/JS.")
                    return

        # Find names in email addresses in "<firstname>.<lastname>@<domain>" format
        if eventName == "EMAILADDR" and self.opts['emailtoname']:
            potential_name = eventData.split("@")[0]

            if "." not in potential_name:
                return

            name = " ".join(map(str.capitalize, potential_name.split(".")))

            # Names usually do not contain numbers
            if re.search("[0-9]", name):
                return

            evt = SpiderFootEvent("HUMAN_NAME", name, self.__name__, event)
            if event.moduleDataSource:
                evt.moduleDataSource = event.moduleDataSource
            else:
                evt.moduleDataSource = "Unknown"
            self.notifyListeners(evt)
            return

        # For RAW_RIR_DATA, there are only specific modules we
        # expect to see RELEVANT names within.
        if eventName == "RAW_RIR_DATA":
            if srcModuleName not in RAW_RIR_SOURCES:
                self.debug("Ignoring RAW_RIR_DATA from untrusted module.")
                return

        # Stage 1: Find things that look (very vaguely) like names
        found = set()
        for r in NAME_RX.findall(eventData):
            # Start off each match as 0 points.
            p = 0
            notindict = False

            # Shouldn't encounter "Firstname's Secondname"
            # (Turkish dotted capital I lower-cases to "i" plus a combining dot)
            first = r[0].replace("\u0130", "I").lower()
            if first[len(first) - 2] == "'" or first[len(first) - 1] == "'":
                continue

            # Strip off trailing ' or 's
            secondOrig = r[1].replace("'s", "")
            secondOrig = secondOrig.rstrip("'")
            second = r[1].replace("\u0130", "I").lower().replace("'s", "")
            second = second.rstrip("'")

            # If both words are not in the dictionary, add 75 points.
            if first not in self.d and second not in self.d:
                self.debug(f"Both first and second names are not in the dictionary, so high chance of name: ({first}:{second}).")
                p += 75
                notindict = True
            else:
                self.debug(first + " was found or " + second + " was found in dictionary.")

            # If the first word is a known popular first name, award 50 points.
            if first in self.n:
                p += 50

            # If either word is 2 characters, subtract 50 points.
            if len(first) == 2 or len(second) == 2:
                p -= 50

            # If the first word is in the dictionary but the second isn't,
            # subtract 40 points.
            if not notindict:
                if first in self.d and second not in self.d:
                    p -= 20

                # If the second word is in the dictionary but the first isn't,
                # reduce 20 points.
                if first not in self.d and second in self.d:
                    p -= 40

            name = r[0] + " " + secondOrig

            self.debug("Name of " + name + " has score: " + str(p))
            if p >= self.opts['algolimit'] and name not in found:
                found.add(name)
                # Notify other modules of what you've found
                evt = SpiderFootEvent("HUMAN_NAME", name, self.__name__, event)
                if event.moduleDataSource:
                    evt.moduleDataSource = event.moduleDataSource
                else:
                    evt.moduleDataSource = "Unknown"
                self.notifyListeners(evt)


# End of sfp_names class
