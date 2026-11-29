# -------------------------------------------------------------------------------
# Name:         sfp_twitter
# Purpose:      Query X (formerly Twitter) for name and location information.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2018-10-17
# Copyright:   (c) bcoles 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import html
import json
import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_twitter(SpiderFootPlugin):

    meta = {
        'name': "Twitter",
        'summary': "Gather name and location from X (formerly Twitter) profiles.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Social Media"],
        'dataSource': {
            'website': "https://x.com/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [],
            'favIcon': "https://abs.twimg.com/favicons/twitter.3.ico",
            'logo': "https://abs.twimg.com/responsive-web/client-web/icon-ios.77d25eba.png",
            'description': "X, formerly Twitter, is an American microblogging and social networking service "
            "on which users post and interact with short messages. "
            "Public profile pages show the account's display name, bio and self-declared location.",
        }
    }

    # Default options
    opts = {
    }

    # Option descriptions
    optdescs = {
    }

    # Networks other modules use for X / Twitter SOCIAL_MEDIA events.
    networks = ["twitter", "x", "x (twitter)", "x (formerly twitter)"]

    # Hosts that serve X profiles.
    hosts = ["twitter.com", "www.twitter.com", "mobile.twitter.com", "x.com", "www.x.com", "mobile.x.com"]

    # First path segments that are site pages rather than accounts.
    reserved = ["home", "i", "intent", "share", "search", "hashtag", "explore", "settings",
                "login", "signup", "messages", "notifications", "tos", "privacy"]

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.__dataSource__ = "Twitter"
        self.results = self.tempStorage()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["SOCIAL_MEDIA"]

    # What events this module produces
    def producedEvents(self):
        return ["RAW_RIR_DATA", "GEOINFO"]

    def screenName(self, network, url):
        """Return the X screen name a SOCIAL_MEDIA profile URL points at, or None."""
        if network.lower() not in self.networks:
            return None

        parsed = urllib.parse.urlparse(url if "://" in url else "https://" + url)
        host = (parsed.hostname or "").lower()

        if host not in self.hosts:
            return None

        # Old style https://twitter.com/#!/name links keep the name in the fragment.
        path = parsed.path
        if path.strip("/") == "" and parsed.fragment.startswith("!/"):
            path = parsed.fragment[1:]

        name = path.strip("/").split("/")[0]
        if not re.match(r"^[A-Za-z0-9_]{1,15}$", name):
            return None

        if name.lower() in self.reserved:
            return None

        return name

    def parseProfile(self, content, screen_name):
        """Extract the display name and location from an x.com profile page.

        x.com server-renders the GraphQL user_result_by_screen_name reply into
        the page as JSON inside JavaScript string literals; there may be several
        partial copies, so fields are merged from every copy for this account.
        The og:title meta tag "Name (@screen_name) on X" is the fallback for
        the name.
        """
        name = None
        location = None

        for m in re.finditer(r'"(\{\\"data\\":\{\\"user_result_by_screen_name\\"(?:[^"\\]|\\.)*)"', content):
            try:
                payload = json.loads(json.loads('"' + m.group(1) + '"'))
            except ValueError as e:
                self.debug(f"Unable to decode embedded profile data: {e}")
                continue

            result = ((payload.get('data') or {}).get('user_result_by_screen_name') or {}).get('result') or {}
            if result.get('__typename') != 'User':
                continue

            core = result.get('core') or {}
            if str(core.get('screen_name') or '').lower() != screen_name.lower():
                continue

            if not name and core.get('name'):
                name = core['name']

            if not location and (result.get('location') or {}).get('location'):
                location = result['location']['location']

        if not name:
            og = re.search(r'<meta property="og:title" content="(.+?) \(@([A-Za-z0-9_]{1,15})\) on X"', content)
            if og and og.group(2).lower() == screen_name.lower():
                name = html.unescape(og.group(1))

        return name, location

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Retrieve profile
        try:
            network = eventData.split(": ")[0]
            url = eventData.split(": ")[1].replace("<SFURL>", "").replace("</SFURL>", "")
        except Exception as e:
            self.debug(f"Unable to parse SOCIAL_MEDIA: {eventData} ({e})")
            return

        screen_name = self.screenName(network, url)
        if not screen_name:
            self.debug(f"Skipping social network profile, {url}, as not a Twitter profile")
            return

        if screen_name.lower() in self.results:
            return

        self.results[screen_name.lower()] = True

        res = self.sf.fetchUrl(f"https://x.com/{screen_name}", timeout=self.opts['_fetchtimeout'],
                               useragent="SpiderFoot")

        if res['content'] is None:
            return

        if res['code'] != "200":
            self.debug(url + " is not a valid Twitter profile")
            return

        human_name, location = self.parseProfile(res['content'], screen_name)

        # Retrieve name
        if human_name:
            e = SpiderFootEvent("RAW_RIR_DATA", "Possible full name: " + human_name,
                                self.__name__, event)
            self.notifyListeners(e)

        # Retrieve location
        if location:
            if len(location) < 3 or len(location) > 100:
                self.debug("Skipping likely invalid location.")
            else:
                e = SpiderFootEvent("GEOINFO", location, self.__name__, event)
                self.notifyListeners(e)

# End of sfp_twitter class
