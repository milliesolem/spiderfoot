# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_google_tag_manager
# Purpose:     Search Google Tag Manager (GTM) for hosts sharing the same GTM code.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2023-10-29
# Copyright:   (c) bcoles 2023
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_google_tag_manager(SpiderFootPlugin):

    meta = {
        'name': "Google Tag Manager",
        'summary': "Search Google Tag Manager (GTM) for hosts sharing the same GTM code.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Passive DNS"],
        'dataSource': {
            'website': "https://tagmanager.google.com",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://marketingplatform.google.com/about/tag-manager/",
                "https://developers.google.com/tag-platform/tag-manager/web",
                "https://developers.google.com/tag-platform/tag-manager/datalayer"
            ],
            'favIcon': "https://google.com/favicon.ico",
            'logo': "https://google.com/favicon.ico",
            'description': "Manage all your website tags without editing code. Google Tag Manager "
            "delivers simple, reliable, easily integrated tag management solutions for free."
        }
    }

    opts = {
        "verify": True
    }

    optdescs = {
        "verify": "Verify identified hostnames resolve to an IP address."
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['WEB_ANALYTICS_ID']

    def producedEvents(self):
        return [
            'DOMAIN_NAME',
            'INTERNET_NAME',
            'AFFILIATE_DOMAIN_NAME',
            'AFFILIATE_INTERNET_NAME',
        ]

    # from: https://stackoverflow.com/a/43211062
    def is_valid_hostname(self, hostname: str = None) -> bool:
        if not hostname:
            return False
        if len(hostname) > 255:
            return False

        hostname = hostname.rstrip(".")
        allowed = re.compile("(?!-)[A-Z0-9-_]{1,63}(?<!-)$", re.IGNORECASE)
        return all(allowed.match(x) for x in hostname.split("."))

    def containerConfig(self, script: str = None) -> str:
        """Return the container's own configuration from a gtm.js response.

        gtm.js starts with `var data = {"resource": {...}, "runtime": [...],
        "blob": {...}, ...};` followed by the generic Tag Manager library.
        Only "resource" (macros, tags, triggers and their predicates) is the
        container owner's configuration. "runtime" holds the code of the
        gallery tag templates in use, which embeds the vendors' collection
        endpoints (bat.bing.com, snap.licdn.com, px.ads.linkedin.com...), and
        "blob" and the library embed Google's own hosts (www.google.com,
        adservice.google.com, ad.doubleclick.net...) in every container.

        Args:
            script (str): gtm.js content

        Returns:
            str: the configuration with JSON slash escapes removed, or None
        """
        if not script:
            return None

        start = script.find('"resource"')
        if start < 0:
            return None

        # The next top-level key ends "resource"; a value that merely reads
        # "runtime" or "blob" is not followed by a colon.
        m = re.compile(r',\s*"(?:runtime|blob)"\s*:').search(script, start)
        end = m.start() if m else script.find('\n};', start)
        if end < 0:
            return None

        return script[start:end].replace("\\/", "/")

    def queryGoogleTagId(self, tag_id: str = None) -> set:
        if not tag_id:
            return None

        params = urllib.parse.urlencode({
            'id': tag_id,
        })

        res = self.sf.fetchUrl(
            f"https://www.googletagmanager.com/gtm.js?{params}",
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent']
        )

        if not res or res['code'] != "200":
            self.debug(f"Invalid GTM tag id: {tag_id}")
            return None

        # Unknown container IDs are answered with HTTP 200 and an empty container
        config = self.containerConfig(res['content'])

        if not config:
            self.debug(f"No GTM container configuration found for tag id: {tag_id}")
            return None

        candidates = list()

        # Lookup tables keyed by page hostname
        candidates.extend(re.findall(r'"map","key","([^"]+?)"', config))

        # Trigger conditions comparing the page hostname or URL
        candidates.extend(re.findall(r'"arg1":"([^"]+?)"', config))

        # Hosts of URLs in tags, variables and triggers
        candidates.extend(re.findall(r'https?://([a-zA-Z0-9][a-zA-Z0-9\.\-]*)', config))

        hosts = list()

        for host in set(candidates):
            host = host.strip().rstrip('.').lower()
            if '.' not in host:
                continue
            # Built-in event names such as gtm.js, gtm.click or gtm.video
            if re.match(r'^gtm\.[a-z_]+$', host):
                continue
            if not self.is_valid_hostname(host):
                continue
            if not self.sf.validHost(host, self.opts['_internettlds']):
                continue
            hosts.append(host)

        return set(hosts)

    def handleEvent(self, event):
        self.debug(f"Received event, {event.eventType}, from {event.module}")

        if self.errorState:
            return

        if event.data in self.results:
            return

        self.results[event.data] = True

        try:
            network, tag_id = event.data.split(": ", 1)
        except Exception as e:
            self.error(f"Unable to parse WEB_ANALYTICS_ID: {event.data} ({e})")
            return

        if network != 'Google Tag Manager':
            return

        tag_id = tag_id.strip()
        if not re.match(r'^GTM-[0-9A-Z]{4,12}$', tag_id, re.IGNORECASE):
            self.debug(f"Invalid GTM tag id: {tag_id}")
            return

        hosts = self.queryGoogleTagId(tag_id)

        if not hosts:
            self.info(f"No hosts found for {tag_id}")
            return

        self.info(f"Retrieved {len(hosts)} results")

        for host in sorted(hosts):
            # we ignore unresolved hosts due to large number of false positives
            if self.opts['verify'] and not self.sf.resolveHost(host) and not self.sf.resolveHost6(host):
                self.debug(f"Potential host name '{host}' could not be resolved")
                continue

            if self.getTarget().matches(host, includeChildren=True, includeParents=True):
                evt_type = 'INTERNET_NAME'
            else:
                evt_type = 'AFFILIATE_INTERNET_NAME'

            evt = SpiderFootEvent(evt_type, host, self.__name__, event)
            self.notifyListeners(evt)

            if self.sf.isDomain(host, self.opts['_internettlds']):
                if evt_type.startswith('AFFILIATE'):
                    evt_type = 'AFFILIATE_DOMAIN_NAME'
                else:
                    evt_type = 'DOMAIN_NAME'

                evt = SpiderFootEvent(evt_type, host, self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_google_tag_manager class
