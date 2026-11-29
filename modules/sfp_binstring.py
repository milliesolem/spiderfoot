# coding: utf-8
# -------------------------------------------------------------------------------
# Name:         sfp_binstring
# Purpose:      Identify strings in binary content.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     03/12/2016
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import re

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_binstring(SpiderFootPlugin):

    meta = {
        'name': "Binary String Extractor",
        'summary': "Attempt to identify strings in binary content.",
        'flags': ["errorprone"],
        'useCases': ["Footprint"],
        'categories': ["Content Analysis"]
    }

    # Default options
    opts = {
        'minwordsize': 5,
        'maxwords': 100,
        'maxfilesize': 1000000,
        'usedict': True,
        'fileexts': ['png', 'gif', 'jpg', 'jpeg', 'tiff', 'tif',
                     'ico', 'flv', 'mp4', 'mp3', 'avi', 'mpg',
                     'mpeg', 'dat', 'mov', 'swf', 'exe', 'bin'],
        'filterchars': '#}{|%^&*()=+,;[]~'
    }

    # Option descriptions
    optdescs = {
        'minwordsize': "Upon finding a string in a binary, ensure it is at least this length. Helps weed out false positives.",
        'usedict': "Use the dictionary to further reduce false positives - any string found must start or end with a word of at least four letters from the dictionary.",
        'fileexts': "File types to fetch and analyse.",
        'maxfilesize': "Maximum file size in bytes to download for analysis.",
        'maxwords': "Stop reporting strings from a single binary after this many are found.",
        'filterchars': "Ignore strings with these characters, as they may just be garbage ASCII."
    }

    results = list()
    d = None
    n = None
    fq = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = list()
        self.__dataSource__ = "Target Website"

        self.d = SpiderFootHelpers.dictionaryWordsFromWordlists()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def isDictionaryWord(self, candidate: str) -> bool:
        """Check whether a string starts or ends with a dictionary word.

        Words shorter than four letters are ignored; the dictionaries hold
        every single letter and most two and three letter combinations,
        which would let any string through.

        Args:
            candidate (str): string found in the binary

        Returns:
            bool: string starts or ends with a dictionary word
        """
        candidate = candidate.lower()
        return any(candidate[:i] in self.d or candidate[-i:] in self.d for i in range(len(candidate), 3, -1))

    def acceptString(self, candidate: str) -> bool:
        """Apply the character and dictionary filters to a string found in a binary.

        Args:
            candidate (str): string found in the binary

        Returns:
            bool: string should be reported
        """
        if self.opts['filterchars']:
            for x in self.opts['filterchars']:
                if x in candidate:
                    return False

        if self.opts['usedict']:
            return self.isDictionaryWord(candidate)

        return True

    def getStrings(self, content):
        """Extract runs of printable characters from binary content.

        Args:
            content (bytes|str): file content; fetchUrl returns bytes when
                content encoding is disabled

        Returns:
            list: strings found, or None if there were none
        """
        if not content:
            return None

        if isinstance(content, bytes):
            # One character per byte, so offsets and lengths match the file
            content = content.decode('latin-1')

        words = list()
        minsize = int(self.opts['minwordsize'])

        # Printable characters other than whitespace are 0x21 to 0x7e
        for result in re.findall(r"[\x21-\x7e]{" + str(minsize) + ",}", content):
            if len(words) >= self.opts['maxwords']:
                break
            if self.acceptString(result):
                words.append(result)

        if len(words) == 0:
            return None

        return words

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["LINKED_URL_INTERNAL"]

    # What events this module produces
    def producedEvents(self):
        return ["RAW_FILE_META_DATA"]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            return

        self.results.append(eventData)

        for fileExt in self.opts['fileexts']:
            if eventData.lower().endswith(f".{fileExt.lower()}") or f".{fileExt.lower()}?" in eventData.lower():
                res = self.sf.fetchUrl(
                    eventData,
                    useragent=self.opts['_useragent'],
                    disableContentEncoding=True,
                    sizeLimit=self.opts['maxfilesize'],
                    verify=False
                )

                if not res or not res['content']:
                    self.debug(f"No content returned from {eventData}")
                    return

                if res['code'] != "200":
                    self.debug(f"Unexpected HTTP response code {res['code']} from {eventData}")
                    return

                # A soft-404 or login page served in place of the file
                ctype = (res.get('headers') or {}).get('content-type', '')
                if ctype.lower().startswith('text/html'):
                    self.debug(f"Ignoring HTML content returned for {eventData}")
                    return

                self.debug(f"Searching {eventData} for strings")
                words = self.getStrings(res['content'])

                if words:
                    wordstr = '\n'.join(words[0:self.opts['maxwords']])
                    evt = SpiderFootEvent("RAW_FILE_META_DATA", wordstr, self.__name__, event)
                    self.notifyListeners(evt)

                return

# End of sfp_binstring class
