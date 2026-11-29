# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_webframework
# Purpose:      Identify the usage of popular web frameworks.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     25/05/2013
# Copyright:   (c) Steve Micallef 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

import re

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

regexps = dict({
    "jQuery": list(['jquery']),  # unlikely false positive
    "YUI": list([r'\/yui\/', r'yui\-', r'yui\.']),
    "Prototype": list([r'\/prototype\/', r'prototype\-', r'prototype\.js']),
    # Asset names only: a "/foundation/" or "/bootstrap/" page path (such as
    # mozilla.org/en-US/foundation/) says nothing about the CSS framework.
    "ZURB Foundation": list([r'foundation(?:[\-.]\d[\d.]*)?(?:\.min)?\.(?:js|css)\b', r'\/foundation-sites[@\/]']),
    "Bootstrap": list([r'bootstrap(?:[\-.]\d[\d.]*)?(?:\.bundle)?(?:\.min)?\.(?:js|css)\b', r'\/bootstrap@\d', r'\/twitter-bootstrap\/']),
    # "extjs" as a word only: "nextjs" (Next.js class names, text) is not ExtJS
    "ExtJS": list([r'[\'\"\=]ext\.js', r'\bextjs\b', r'\/ext\/*\.js', r'\/ext-all(?:-debug)?\.js\b']),
    "Mootools": list([r'\/mootools\/', r'mootools\-', r'mootools\.js']),
    "Dojo": list([r'\/dojo\/', r'[\'\"\=]dojo\-', r'[\'\"\=]dojo\.js']),
    "Wordpress": list([r'\/wp-includes\/', r'\/wp-content\/']),
    "Next.js": list([r'\/_next\/static\/', r'__NEXT_DATA__']),
    "Nuxt": list([r'\/_nuxt\/', r'window\.__NUXT__']),
    "Astro": list([r'\/_astro\/', r'<astro-island']),
    "SvelteKit": list([r'\/_app\/immutable\/', r'__sveltekit_']),
    "Gatsby": list([r'id=[\"\']___gatsby[\"\']']),
    "Angular": list([r'\sng-version=[\"\']\d']),
    "React": list([r'\sdata-reactroot', r'react-dom(?:\.production)?(?:\.min)?\.js']),
    "Vue.js": list([r'\sdata-v-[0-9a-f]{8}\b', r'\/vue(?:\.global|\.runtime(?:\.global)?|\.esm-browser)?(?:\.prod)?(?:\.min)?\.js\b', r'(?:\/npm\/|unpkg\.com\/)vue@\d']),
    "Drupal": list([r'drupal-settings-json', r'Drupal\.settings', r'\/sites\/default\/files\/']),
    "Joomla": list([r'joomla-script-options', r'\/media\/jui\/js\/']),
    "Shopify": list([r'cdn\.shopify\.com\/', r'Shopify\.theme']),
    "Squarespace": list([r'static1\.squarespace\.com\/']),
    "Wix": list([r'static\.parastorage\.com\/', r'static\.wixstatic\.com\/']),
    "Django": list([r'name=[\"\']csrfmiddlewaretoken[\"\']']),
    "Ruby on Rails": list([r'<meta\s+name=[\"\']csrf-param[\"\']\s+content=[\"\']authenticity_token[\"\']']),
    "ASP.NET": list([r'id=[\"\']__VIEWSTATE[\"\']']),
    "htmx": list([r'htmx(?:\.min)?\.js\b', r'\shx-(?:get|post)=']),
    "XenForo": list([r'<html[^<>]*\sid=[\"\']XF[\"\']', r'\bXF\.config\b']),
})

# <meta name="generator" content="..."> values (either attribute order,
# quoted or not) that name a framework, CMS or forum engine. A tag may not
# contain "<" and is at most 2 KB, so content full of unterminated "<meta"
# strings is scanned in linear time.
META_TAG_RX = re.compile(r'<meta\s([^<>]{1,2048})>', re.IGNORECASE)
GENERATOR_NAME_RX = re.compile(r'(?:^|\s)name\s*=\s*[\"\']?generator(?:[\"\'\s/]|$)', re.IGNORECASE)
CONTENT_ATTR_RX = re.compile(r'(?:^|\s)content\s*=\s*(?:\"([^\"]*)\"|\'([^\']*)\'|([^\s\"\'>]+))', re.IGNORECASE)
generators = dict({
    "wordpress": "Wordpress",
    "joomla": "Joomla",
    "drupal": "Drupal",
    "typo3": "TYPO3",
    "hugo": "Hugo",
    "jekyll": "Jekyll",
    "astro": "Astro",
    "gatsby": "Gatsby",
    "docusaurus": "Docusaurus",
    "ghost": "Ghost",
    "wix.com": "Wix",
    "squarespace": "Squarespace",
    "webflow": "Webflow",
    "mediawiki": "MediaWiki",
    "discourse": "Discourse",
    "vbulletin": "vBulletin",
    "xenforo": "XenForo",
    "phpbb": "phpBB",
    "mybb": "MyBB",
    "invision community": "Invision Community",
    "blogger": "Blogger",
})


class sfp_webframework(SpiderFootPlugin):

    meta = {
        'name': "Web Framework Identifier",
        'summary': "Identify the usage of popular web frameworks like jQuery, React, Next.js, WordPress and others.",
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
        return ["URL_WEB_FRAMEWORK"]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        eventSource = event.actualSource

        # We only want web content
        if srcModuleName != "sfp_spider":
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if not eventSource:
            self.debug("Web content without a source URL, skipping.")
            return

        if eventSource not in self.results:
            self.results[eventSource] = list()

        # We only want web content for pages on the target site
        if not self.getTarget().matches(self.sf.urlFQDN(eventSource)):
            self.debug("Not collecting web content information for external sites.")
            return

        for regexpGrp in self.identify(eventData):
            if regexpGrp in self.results[eventSource]:
                continue

            self.info("Matched " + regexpGrp + " in content from " + eventSource)
            self.results[eventSource] = self.results[eventSource] + [regexpGrp]
            evt = SpiderFootEvent("URL_WEB_FRAMEWORK", regexpGrp,
                                  self.__name__, event)
            self.notifyListeners(evt)

    @staticmethod
    def identify(content: str) -> list:
        """Frameworks a page appears to be built with.

        Args:
            content (str): page source

        Returns:
            list: framework names, in the order of the regexps table
        """
        found = list()

        for regexpGrp, patterns in regexps.items():
            for regex in patterns:
                if re.search(regex, content, re.IGNORECASE):
                    found.append(regexpGrp)
                    break

        for tag in META_TAG_RX.finditer(content):
            attrs = tag.group(1)
            if not GENERATOR_NAME_RX.search(attrs):
                continue
            m = CONTENT_ATTR_RX.search(attrs)
            if not m:
                continue
            value = (m.group(1) or m.group(2) or m.group(3) or '').strip().lower()
            for prefix, name in generators.items():
                if value.startswith(prefix) and name not in found:
                    found.append(name)

        return found

# End of sfp_webframework class
