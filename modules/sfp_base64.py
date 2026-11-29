# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_base64
# Purpose:      Identifies (best-effort) Base64-encoded strings in URLs.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     31/01/2017
# Copyright:   (c) Steve Micallef 2017
# -------------------------------------------------------------------------------

import base64
import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_base64(SpiderFootPlugin):

    meta = {
        'name': "Base64 Decoder",
        'summary': "Identify Base64-encoded strings in URLs, often revealing interesting hidden information.",
        'flags': [],
        'useCases': ["Investigate", "Passive"],
        'categories': ["Content Analysis"]
    }

    # Default options
    opts = {
        'minlength': 10
    }

    # Option descriptions
    optdescs = {
        'minlength': "The minimum length a string that looks like a base64-encoded string needs to be."
    }

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.__dataSource__ = "Target Website"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["LINKED_URL_INTERNAL"]

    # What events this module produces
    def producedEvents(self):
        return ["BASE64_DATA"]

    @staticmethod
    def candidates(match: str) -> list:
        """Return the strings within a padded match that may be the encoded value.

        A match can swallow preceding path segments or words (for example
        "download/U3BpZGVyRm9vdCA0LjAuMA=="), so after the full match each
        shorter tail starting after a '/', '-' or '_' is tried as well,
        longest first.

        Args:
            match (str): padded base64-looking string

        Returns:
            list: candidate strings, longest first
        """
        ret = [match]
        for i, c in enumerate(match):
            if c in "/-_" and i + 1 < len(match):
                ret.append(match[i + 1:])
        return ret

    @staticmethod
    def decode(candidate: str):
        """Decode a standard or URL-safe base64 string to printable text.

        Args:
            candidate (str): base64-looking string

        Returns:
            str: decoded text, or None if it does not decode to printable UTF-8 text
        """
        urlsafe = '-' in candidate or '_' in candidate
        if urlsafe and ('+' in candidate or '/' in candidate):
            return None

        try:
            if urlsafe:
                raw = base64.b64decode(candidate, altchars=b'-_', validate=True)
            else:
                raw = base64.b64decode(candidate, validate=True)
            text = raw.decode('utf-8')
        except ValueError:
            # binascii.Error and UnicodeDecodeError are both ValueErrors
            return None

        if not text.strip():
            return None

        # Random strings that happen to be valid base64 decode to binary junk
        if not all(c.isprintable() or c in "\r\n\t" for c in text):
            return None

        return text

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        decoded_data = urllib.parse.unquote(eventData)
        minlen = int(self.opts['minlength'])
        found = set()

        # Note: this will miss base64 encoded strings with no padding
        # (strings which do not end with '=' or '==')
        pat = re.compile(r"([A-Za-z0-9+\/_\-]+={1,2})")
        for match in re.findall(pat, decoded_data):
            if self.checkForStop():
                return

            for candidate in self.candidates(match):
                if len(candidate) < minlen:
                    break

                # Base64-encoded strings don't look like normal strings
                caps = sum(1 for c in candidate if c.isupper())
                if caps < (minlen / 4):
                    continue

                text = self.decode(candidate)
                if text is None:
                    self.debug(f"Unable to base64-decode string: {candidate}")
                    continue

                if candidate in found:
                    break
                found.add(candidate)

                self.info(f"Found Base64 string: {candidate}")
                evt = SpiderFootEvent("BASE64_DATA", f"{candidate} ({text})", self.__name__, event)
                self.notifyListeners(evt)
                break

# End of sfp_base64 class
