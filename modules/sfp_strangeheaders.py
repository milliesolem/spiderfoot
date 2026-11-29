# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_strangeheaders
# Purpose:      SpiderFoot plug-in for identifying non-standard HTTP headers
#               in web server responses.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     01/12/2013
# Copyright:   (c) Steve Micallef 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

import json

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

# Standard headers: the IANA HTTP Field Name Registry (permanent, provisional
# and deprecated entries, https://www.iana.org/assignments/http-fields/,
# fetched 2026-11-29), the original list taken from
# http://en.wikipedia.org/wiki/List_of_HTTP_header_fields and de-facto
# browser headers documented on MDN (X-XSS-Protection, Report-To, ...).
# Anything else (CDN, framework or application specific) is reported.
headers = frozenset([
    "a-im", "accept", "accept-additions", "accept-ch", "accept-charset", "accept-datetime",
    "accept-encoding", "accept-features", "accept-language", "accept-patch", "accept-post",
    "accept-query", "accept-ranges", "accept-signature", "access-control-allow-credentials",
    "access-control-allow-headers", "access-control-allow-methods",
    "access-control-allow-origin", "access-control-allow-private-network",
    "access-control-expose-headers", "access-control-max-age", "access-control-request-headers",
    "access-control-request-method", "activate-storage-access", "age", "allow", "alpn",
    "alt-svc", "alt-used", "alternates", "amp-cache-transform", "apply-to-redirect-ref",
    "attribution-reporting-register-source", "attribution-reporting-register-trigger",
    "authentication-control", "authentication-info", "authorization", "available-dictionary",
    "c-pep-info", "cache-control", "cache-group-invalidation", "cache-groups", "cache-status",
    "cal-managed-id", "caldav-timezones", "capsule-protocol", "cdn-cache-control", "cdn-loop",
    "cert-not-after", "cert-not-before", "clear-site-data", "client-cert", "client-cert-chain",
    "close", "cmcd-object", "cmcd-request", "cmcd-session", "cmcd-status", "cmsd-dynamic",
    "cmsd-static", "concealed-auth-export", "configuration-context", "connect-udp-bind",
    "connection", "content-digest", "content-disposition", "content-dpr", "content-encoding",
    "content-id", "content-language", "content-length", "content-location", "content-md5",
    "content-range", "content-security-policy", "content-security-policy-report-only",
    "content-type", "cookie", "critical-ch", "cross-origin-embedder-policy",
    "cross-origin-embedder-policy-report-only", "cross-origin-opener-policy",
    "cross-origin-opener-policy-report-only", "cross-origin-resource-policy",
    "cta-common-access-token", "dasl", "date", "dav", "delta-base", "deprecation", "depth",
    "destination", "detached-jws", "dictionary-id", "differential-id", "document-policy",
    "dpop", "dpop-nonce", "early-data", "ediint-features", "etag", "expect", "expect-ct",
    "expires", "feature-policy", "forwarded", "from", "hobareg", "host", "if", "if-match",
    "if-modified-since", "if-none-match", "if-range", "if-schedule-tag-match",
    "if-unmodified-since", "im", "include-referred-token-binding-id", "incremental",
    "isolation", "keep-alive", "label", "large-allocation", "last-event-id", "last-modified",
    "link", "link-template", "location", "lock-token", "max-forwards", "memento-datetime",
    "meter", "mime-version", "negotiate", "nel", "no-vary-search", "observe-browsing-topics",
    "odata-entityid", "odata-isolation", "odata-maxversion", "odata-version",
    "optional-www-authenticate", "ordering-type", "origin", "origin-agent-cluster", "oscore",
    "oslc-core-version", "overwrite", "p3p", "permissions-policy", "ping-from", "ping-to",
    "position", "pragma", "prefer", "preference-applied", "priority", "protocol-info",
    "protocol-query", "proxy-authenticate", "proxy-authentication-info", "proxy-authorization",
    "proxy-public-address", "proxy-status", "public-key-pins", "public-key-pins-report-only",
    "range", "redirect-ref", "referer", "referrer-policy", "refresh", "repeatability-client-id",
    "repeatability-first-sent", "repeatability-request-id", "repeatability-result",
    "replay-nonce", "report-to", "reporting-endpoints", "repr-digest", "retry-after",
    "schedule-reply", "schedule-tag", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site",
    "sec-fetch-storage-access", "sec-fetch-user", "sec-gpc", "sec-purpose", "sec-token-binding",
    "sec-websocket-accept", "sec-websocket-extensions", "sec-websocket-key",
    "sec-websocket-protocol", "sec-websocket-version", "server", "server-timing",
    "service-worker-allowed", "set-cookie", "set-txn", "signature", "signature-input", "slug",
    "soapaction", "sourcemap", "speculation-rules", "status", "status-uri",
    "strict-transport-security", "sunset", "supports-loading-mode", "surrogate-capability",
    "surrogate-control", "tcn", "te", "timeout", "timing-allow-origin", "tk", "topic",
    "traceparent", "tracestate", "trailer", "transfer-encoding", "ttl", "unencoded-digest",
    "upgrade", "urgency", "use-as-dictionary", "user-agent", "variant-vary", "vary", "via",
    "want-content-digest", "want-repr-digest", "want-unencoded-digest", "warning",
    "www-authenticate", "x-content-duration", "x-content-security-policy",
    "x-content-type-options", "x-correlation-id", "x-dns-prefetch-control",
    "x-download-options", "x-frame-options", "x-permitted-cross-domain-policies",
    "x-powered-by", "x-request-id", "x-robots-tag", "x-sourcemap", "x-ua-compatible",
    "x-webkit-csp", "x-xss-protection",
])


class sfp_strangeheaders(SpiderFootPlugin):

    meta = {
        'name': "Strange Header Identifier",
        'summary': "Obtain non-standard HTTP headers returned by web servers.",
        'flags': [],
        'useCases': ["Footprint", "Passive"],
        'categories': ["Content Analysis"]
    }

    opts = {}
    optdescs = {}

    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.__dataSource__ = "Target Website"

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["WEBSERVER_HTTPHEADERS"]

    # What events this module produces
    def producedEvents(self):
        return ["WEBSERVER_STRANGEHEADER"]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        eventSource = event.actualSource

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if not eventSource:
            self.debug("HTTP headers without a source URL, skipping.")
            return

        if eventSource in self.results:
            return

        self.results[eventSource] = True

        fqdn = self.sf.urlFQDN(eventSource)
        if not self.getTarget().matches(fqdn):
            self.debug(f"Not collecting header information for external sites. Ignoring HTTP headers from {fqdn}")
            return

        try:
            data = json.loads(eventData)
        except Exception:
            self.error("Received HTTP headers from another module in an unexpected format.")
            return

        if not isinstance(data, dict):
            self.error("Received HTTP headers from another module in an unexpected format.")
            return

        for key in data:
            if str(key).lower() not in headers:
                evt = SpiderFootEvent("WEBSERVER_STRANGEHEADER", f"{key}: {data[key]}", self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_strangeheaders class
