# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_webanalytics
# Purpose:     Scans retrieved content by other modules (such as sfp_spider and
#              sfp_dnsraw) and retrieves web analytics and tracking IDs.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2018-10-28
# Copyright:   (c) bcoles 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
from collections import namedtuple

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

UUID = r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}'

# <meta ...> tags and their attributes. The tag length is bounded so that
# page content with many unterminated "<meta" strings costs linear time.
META_TAG_RX = re.compile(r'<meta\s([^<>]{1,2048})>', re.IGNORECASE)
META_ATTR_RX = re.compile(r'([a-z][\w:.\-]*)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'>]+))', re.IGNORECASE)

# A <meta name="..." content="..."> value to look for: lower-cased name and
# a regex the whole content value must match.
MetaTag = namedtuple('MetaTag', ['name', 'value'])


def _meta(name: str, value: str) -> MetaTag:
    """Match <meta name="name" content="value">, either attribute order, any quoting."""
    return MetaTag(name.lower(), re.compile(value, re.IGNORECASE))


def metaContents(content: str) -> dict:
    """Content values of a page's <meta> tags, by lower-cased name attribute.

    Args:
        content (str): page source

    Returns:
        dict: name -> list of content values, in page order
    """
    tags = dict()
    for tag in META_TAG_RX.finditer(content):
        attrs = dict()
        for a in META_ATTR_RX.finditer(tag.group(1)):
            value = next((g for g in a.groups()[1:] if g is not None), '')
            attrs.setdefault(a.group(1).lower(), value.strip())
        if attrs.get('name') and 'content' in attrs:
            tags.setdefault(attrs['name'].lower(), []).append(attrs['content'])
    return tags


# IDs found in web page content: (label, compiled regex or MetaTag,
# placeholder test). For a regex the ID is the first non-empty group of each
# match; for a MetaTag it is the content value of a matching <meta> tag.
CONTENT_IDS = [
    # Universal Analytics (stopped processing data in July 2023, still
    # embedded in many pages and useful to link sites to one account).
    ("Google Analytics", re.compile(r"\b(ua-\d{4,10}-\d{1,4})\b", re.IGNORECASE),
     lambda m: m.lower().startswith(('ua-000000-', 'ua-123456-', 'ua-12345678'))),
    # Google Analytics 4 measurement ID, as used by gtag.js
    # (https://developers.google.com/tag-platform/gtagjs/install):
    # gtag/js?id=G-XXXXXXXXXX and gtag('config', 'G-XXXXXXXXXX')
    ("Google Analytics", re.compile(r"[=\'\"](G-[A-Z0-9]{8,12})(?=[\'\"&])"),
     lambda m: not re.search(r'\d', m)),
    # Google Ads conversion tag ID: gtag('config', 'AW-123456789')
    ("Google Ads", re.compile(r"[=\'\"](AW-\d{9,11})(?=[\'\"&/])"),
     lambda m: m.startswith('AW-123456789')),
    ("Google AdSense", re.compile(r"\b(pub-\d{10,20})\b", re.IGNORECASE),
     lambda m: m.lower().startswith('pub-12345678')),
    ("Google Tag Manager", re.compile(r"\b(GTM-[0-9a-zA-Z]{6,10})\b"),
     lambda m: m.upper().startswith('GTM-XXXXXX')),
    # https://developers.google.com/site-verification/v1/getting_started
    ("Google Site Verification", _meta('google-site-verification', r'[a-z0-9\-\+_=]{43,44}'), None),
    ("Google Site Verification", _meta('verify-v1', r'[a-z0-9\-\+_=]{43,44}'), None),
    # https://www.bing.com/webmasters/help/add-and-verify-site-12184f8b
    ("Bing Site Verification", _meta('msvalidate.01', r'[a-f0-9]{32}'), None),
    ("Yandex Site Verification", _meta('yandex-verification', r'[a-f0-9]{16}'), None),
    # https://developers.facebook.com/docs/sharing/domain-verification/
    ("Facebook Domain Verification", _meta('facebook-domain-verification', r'[a-z0-9]{30}'), None),
    ("Ahrefs Site Verification", _meta('ahrefs-site-verification', r'[a-f0-9]{64}'), None),
    # Meta Pixel: fbq('init', '123456789012345')
    ("Facebook Pixel", re.compile(r"fbq\(\s*[\'\"]init[\'\"]\s*,\s*[\'\"]?(\d{15,16})\b"), None),
    # Yandex Metrica: ym(12345678, "init", {...})
    ("Yandex Metrica", re.compile(r"\bym\(\s*(\d{6,10})\s*,\s*[\'\"]init[\'\"]"), None),
    # Hotjar: h._hjSettings={hjid:1234567,hjsv:6}
    ("Hotjar", re.compile(r"\bhjid\s*:\s*(\d{5,9})\b"), None),
    # Microsoft Clarity: (window, document, "clarity", "script", "abcdefghij")
    ("Microsoft Clarity", re.compile(r"[\'\"]clarity[\'\"]\s*,\s*[\'\"]script[\'\"]\s*,\s*[\'\"]([a-z0-9]{8,12})[\'\"]"), None),
]

# Verification tokens published in DNS TXT records: (label, regex).
DNS_IDS = [
    # https://developers.google.com/site-verification/v1/getting_started
    ("Google Site Verification", r'google-site-verification=([a-z0-9\-\+_=]{43,44})$'),
    # https://support.logmeininc.com/openvoice/help/adding-a-txt-record-to-a-dns-server-ov710011
    ("LogMeIn Domain Verification", r'logmein-domain-confirmation ([A-Z0-9]{24})$'),
    ("LogMeIn Domain Verification", r'logmein-verification-code=(' + UUID + ')$'),
    # https://support.docusign.com/en/guides/org-admin-guide-domains
    ("DocuSign Domain Verification", r'docusign=(' + UUID + ')$'),
    # https://support.globalsign.com/customer/en/portal/articles/2167245-performing-domain-verification---dns-txt-record
    ("GlobalSign Site Verification", r'globalsign-domain-verification=([a-z0-9\-\+_=]{42,44})$'),
    # https://confluence.atlassian.com/cloud/verify-a-domain-for-your-organization-873871234.html
    ("Atlassian Domain Verification", r'atlassian-domain-verification=([a-z0-9\-\+\/_=]{64})$'),
    # https://helpx.adobe.com/au/enterprise/using/verify-domain-ownership.html
    ("Adobe IDP Site Verification", r'adobe-idp-site-verification=(' + UUID + ')$'),
    ("Adobe IDP Site Verification", r'adobe-idp-site-verification=([a-f0-9]{64})$'),
    # https://helpx.adobe.com/sign/help/domain_claiming.html
    ("Adobe Domain Verification", r'adobe-sign-verification=([a-f0-9]{32})$'),
    # https://stripe.com/docs/apple-pay/web#going-live
    ("Stripe Domain Verification", r'stripe-verification=([a-f0-9]{64})$'),
    # https://community.teamviewer.com/t5/Knowledge-Base/Single-Sign-On-SSO/ta-p/30784
    ("TeamViewer SSO Verification", r'teamviewer-sso-verification=([a-f0-9]{32})$'),
    ("Aliyun Site Verification", r'aliyun-site-verification=(' + UUID + ')$'),
    # https://developers.facebook.com/docs/sharing/domain-verification/
    ("Facebook Domain Verification", r'facebook-domain-verification=([a-z0-9]{30})$'),
    ("Citrix Domain Verification", r'citrix-verification-code=(' + UUID + ')$'),
    # https://help.dropbox.com/teams-admins/admin/domain-insights-account-capture#verify
    ("Dropbox Domain Verification", r'dropbox-domain-verification=([a-z0-9]{12})$'),
    # https://support.detectify.com/customer/en/portal/articles/2836806-verification-with-dns-txt-
    ("Detectify Domain Verification", r'detectify-verification=([a-f0-9]{32})$'),
    # Drift now publishes "drift-domain-verification=" records.
    ("Drift Domain Verification", r'drift-(?:domain-)?verification=([a-f0-9]{64})$'),
    # https://help.ahrefs.com/en/articles/1431155-how-do-i-finish-crawling-my-website-faster-in-site-audit
    ("Ahrefs Site Verification", r'ahrefs-site-verification_([a-f0-9]{64})$'),
    # https://help.statuspage.io/help/domain-ownership
    ("Statuspage Domain Verification", r'status-page-domain-verification=([a-z0-9]{12})$'),
    # https://support.zoom.us/hc/en-us/articles/203395207-What-is-Managed-Domain-
    # Older tokens are 22 characters, current ones (in a
    # "zoom-domain-verification=ZOOM_verify_..." record) are 32 hex digits.
    ("Zoom.us Domain Verification", r'ZOOM_verify_([a-z0-9\-\+\/_=]{22,32})$'),
    ("Mail.ru Domain Verification", r'mailru-verification: ([a-z0-9]{16})$'),
    ("Yandex Domain Verification", r'yandex-verification: ([a-z0-9]{16})$'),
    # https://support.brave.com/hc/en-us/articles/360021408352-How-do-I-verify-my-channel-
    ("Brave Ledger Verification", r'brave-ledger-verification=([a-z0-9]+)$'),
    ("have-i-been-pwned Verification", r'have-i-been-pwned-verification=([a-f0-9]+)$'),
    # https://www.ciscolive.com/c/dam/r/ciscolive/us/docs/2016/pdf/TECCOL-2982.pdf
    ("Cisco Live Domain Verification", r'cisco-ci-domain-verification=([a-f0-9]+)$'),
    # https://learn.microsoft.com/en-us/microsoft-365/admin/get-help-with-domains/create-dns-records-at-any-dns-hosting-provider
    ("Microsoft 365 Domain Verification", r'^MS=(ms\d{8})$'),
    # https://developer.apple.com/help/account/capabilities/configure-domains
    ("Apple Domain Verification", r'^apple-domain-verification=([a-z0-9]{16})$'),
    # https://docs.docker.com/security/provisioning/domain-management/
    ("Docker Domain Verification", r'^docker-verification=(' + UUID + ')$'),
    # Tokens seen on mozilla.org and stripe.com TXT records (2026-11-29).
    ("OpenAI Domain Verification", r'^openai-domain-verification=(dv-[a-z0-9]{20,32})$'),
    ("HackerOne Domain Verification", r'^h1-domain-verification=([a-z0-9]{40,56})$'),
    ("Canva Domain Verification", r'^canva-site-verification=([a-z0-9\-_]{22})$'),
]
DNS_IDS = [(label, re.compile(rx, re.IGNORECASE)) for label, rx in DNS_IDS]


class sfp_webanalytics(SpiderFootPlugin):

    meta = {
        'name': "Web Analytics Extractor",
        'summary': "Identify web analytics IDs in scraped webpages and DNS TXT records.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Content Analysis"]
    }

    opts = {}
    optdescs = {}

    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ['TARGET_WEB_CONTENT', 'DNS_TEXT']

    # What events this module produces
    def producedEvents(self):
        return ["WEB_ANALYTICS_ID"]

    def findContentIds(self, content: str) -> list:
        """Analytics and verification IDs in a web page.

        Args:
            content (str): page source

        Returns:
            list: "<label>: <id>" strings, in order found, without duplicates
        """
        found = list()
        meta = None

        for label, rx, placeholder in CONTENT_IDS:
            if isinstance(rx, MetaTag):
                if meta is None:
                    meta = metaContents(content)
                values = [v for v in meta.get(rx.name, []) if rx.value.fullmatch(v)]
            else:
                values = [next((g for g in m.groups() if g), None) for m in rx.finditer(content)]

            for value in values:
                if not value:
                    continue
                if placeholder and placeholder(value):
                    continue
                item = f"{label}: {value}"
                if item not in found:
                    self.debug(f"{label} match: {value}")
                    found.append(item)

        # Quantcast
        if '_qevents.push' in content:
            for m in re.findall(r"\bqacct:\"(p-[a-z0-9]+)\"", content, re.IGNORECASE):
                item = f"Quantcast: {m}"
                if item not in found:
                    self.debug(f"Quantcast match: {m}")
                    found.append(item)

        return found

    def findDnsIds(self, record: str) -> list:
        """Verification tokens in one DNS TXT record.

        Args:
            record (str): TXT record value

        Returns:
            list: "<label>: <id>" strings
        """
        found = list()
        record = record.strip()

        for label, rx in DNS_IDS:
            for m in rx.findall(record):
                item = f"{label}: {m}"
                if item not in found:
                    found.append(item)

        return found

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        sourceData = self.sf.hashstring(eventData)

        if sourceData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[sourceData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if event.moduleDataSource:
            datasource = event.moduleDataSource
        else:
            datasource = "Unknown"

        if eventName == 'TARGET_WEB_CONTENT':
            found = self.findContentIds(eventData)
        elif eventName == 'DNS_TEXT':
            found = self.findDnsIds(eventData)
        else:
            return

        for item in found:
            evt = SpiderFootEvent("WEB_ANALYTICS_ID", item, self.__name__, event)
            evt.moduleDataSource = datasource
            self.notifyListeners(evt)

# End of sfp_webanalytics class
