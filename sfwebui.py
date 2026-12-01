# -*- coding: utf-8 -*-
# -----------------------------------------------------------------
# Name:         sfwebui
# Purpose:      User interface class for use with a web browser
#
# Author:       Steve Micallef <steve@binarypool.com>
#
# Created:      30/09/2012
# Copyright:    (c) Steve Micallef 2012
# License:      MIT
# -----------------------------------------------------------------
import csv
import functools
import hashlib
import hmac
import html
import inspect
import ipaddress
import json
import logging
import multiprocessing as mp
import re
import secrets
import string
import threading
import time
import typing
import unicodedata
from collections import OrderedDict, deque
from contextlib import suppress
from copy import deepcopy
from io import BytesIO, StringIO
from operator import itemgetter
from urllib.parse import quote, urlsplit

import cherrypy
from cherrypy import _cperror

from mako.lookup import TemplateLookup
from mako.template import Template

import openpyxl
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE

import secure

from sflib import SpiderFoot

from sfscan import ACTIVE, STOP_REQUESTED, STOPPABLE, requestScanStop, startSpiderFootScanner, sweepOrphanedScans

from spiderfoot import SpiderFootDb
from spiderfoot import SpiderFootHelpers
from spiderfoot import SpiderFootTarget
from spiderfoot import __version__
from spiderfoot.config import saved_settings
from spiderfoot.cryptocurrency import COINS
from spiderfoot.db import SpiderFootScannerLock
from spiderfoot.logger import logListenerSetup, logWorkerSetup, stop_listener

mp.set_start_method("spawn", force=True)

# Every ${} in a template is HTML-escaped unless it says "| n".
TEMPLATE_FILTERS = ['h']

# Scan states /stopscan acts on (sfscan honours a stop in each of them), and
# the states of a scan already stopping, for which a stop changes nothing.
SCAN_STOPPABLE = STOPPABLE
SCAN_STOPPING = STOP_REQUESTED
# States of a scan that has not ended: /scandelete refuses them, unless the
# scan's scanner process is proven dead (sfscan.sweepOrphanedScans), or the
# operator forces the deletion of one whose scanner's liveness is unknown.
SCAN_ACTIVE = ACTIVE

# /scanlist, /scanstatus and /query (the MCP web backend reads through it) end
# the scans whose scanner died while this server kept running, at most once
# per this many seconds.
ORPHAN_SWEEP_INTERVAL = 30.0

# Option names whose values are secrets: the settings page never writes them
# into its HTML. Checked case-insensitively against the option's own name.
_SECRET_OPTION = re.compile(r'api_?key|apikey|password|passwd|pwd|secret|token|cookie', re.IGNORECASE)
SECRET_OPTIONS = frozenset({'auth_header_secret', 'searxng_password', 'searxng_auth_header_secret'})


def is_secret_option(name: str) -> bool:
    """Whether an option holds a secret (API key, password, token, cookie, auth header).

    Args:
        name (str): option name, global ("_socks5pwd") or a module's ("api_key")

    Returns:
        bool: the settings page shows it as a password field that never holds the stored value
    """
    text = str(name or '')
    return text in SECRET_OPTIONS or bool(_SECRET_OPTION.search(text))


# URL options (url, searxng_url, blocklist_url ...): a value written
# scheme://user:password@host carries a credential in its user information.
_URL_OPTION = re.compile(r'(^|_)url$', re.IGNORECASE)
_URL_AUTHORITY = re.compile(r'^\s*([A-Za-z][A-Za-z0-9+.-]*:)?//([^/?#\s]*)')


def url_credentials_shown(name: str, value: typing.Any) -> typing.Optional[str]:
    """How the settings page shows a URL option whose value carries user information.

    Args:
        name (str): option name
        value: the option's stored value

    Returns:
        str: the URL's scheme and host with its user information left out
        ("https://•••@searx.example.org"), or "•••" when no host can be told
        apart from it; None for any other option or value (nothing to hide)
    """
    if not _URL_OPTION.search(str(name or '')) or not isinstance(value, str) or '@' not in value:
        return None
    match = _URL_AUTHORITY.match(value)
    if not match or '@' not in match.group(2):
        # an @ outside a recognisable authority: show nothing of it rather than guess
        return '•••'
    host = match.group(2).rsplit('@', 1)[1]
    return f"{match.group(1) or ''}//•••@{host}" if host else '•••'


def is_secret_setting(name: str, value: typing.Any) -> bool:
    """Whether the settings page must keep an option's stored value out of its HTML.

    Args:
        name (str): option name
        value: the option's stored value

    Returns:
        bool: a secret option (is_secret_option), or a URL option whose value carries user information
    """
    return is_secret_option(name) or url_credentials_shown(name, value) is not None


# How /scanopts shows a secret of a scan's stored configuration (the same
# rule as the settings page: is_secret_setting, url_credentials_shown).
SECRET_SET = "(set)"  # noqa: S105 - a marker shown in place of a secret, not one
SECRET_NOT_SET = "(not set)"  # noqa: S105 - a marker, not a secret


def masked_option(name: str, value: typing.Any, current: typing.Any = None) -> tuple:
    """How a stored option is shown outside the settings form, with its secret left out.

    Args:
        name (str): option name, global ("_socks5pwd") or a module's ("api_key")
        value: the stored value
        current: the option's value in the running configuration, for its type: a
            switch (bool) is never a secret, as on the settings page

    Returns:
        tuple: (value to show, None) for an option that is no secret, else
        (SECRET_SET or SECRET_NOT_SET or the URL without its user information,
        "set", "unset" or "url")
    """
    if isinstance(current, bool) or isinstance(value, bool) or not is_secret_setting(name, value):
        return value, None
    text = ','.join(str(x) for x in value) if isinstance(value, list) else str(value if value is not None else '')
    if not text.strip():
        return SECRET_NOT_SET, 'unset'
    url = url_credentials_shown(name, text)
    if url is not None:
        return url, 'url'
    return SECRET_SET, 'set'


# CSV exports: a cell a spreadsheet would read as a formula (=HYPERLINK(...),
# +cmd|..., @SUM(...)) gets a leading single quote. The rule lives in
# SpiderFootHelpers.csvCell, which sf.py -o csv (sfp__stor_stdout) uses too.
csv_cell = SpiderFootHelpers.csvCell


class _CsvExportWriter:
    """csv.writer whose rows go through csv_cell."""

    def __init__(self, fileobj: typing.IO, dialect: str) -> None:
        self._writer = csv.writer(fileobj, dialect=dialect)

    def writerow(self, row: typing.Iterable) -> None:
        self._writer.writerow([csv_cell(value) for value in row])


def csv_export_writer(fileobj: typing.IO, dialect: str = "excel") -> _CsvExportWriter:
    """The writer every CSV export uses: values from scans are data, never formulas.

    Args:
        fileobj: where the CSV goes
        dialect (str): CSV dialect

    Returns:
        _CsvExportWriter: writer with writerow()
    """
    return _CsvExportWriter(fileobj, dialect)


# --- Requests from other sites (CSRF) and other host names (DNS rebinding) ---

def _default_port(scheme: str) -> typing.Optional[int]:
    return {'http': 80, 'https': 443}.get(scheme)


def parse_origin(value: typing.Any) -> typing.Optional[tuple]:
    """The origin of a URL, an Origin header or scheme://Host.

    Args:
        value: text such as "https://Example.org", "http://[::1]:5001/scaninfo?id=x"

    Returns:
        tuple: (scheme, host, port), lower case, with the default port filled in;
        None when there is none ("null", no host, an unknown scheme without a port)
    """
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parts = urlsplit(value.strip())
        scheme = parts.scheme.lower()
        host = (parts.hostname or '').rstrip('.')
        port = parts.port or _default_port(scheme)
    except ValueError:
        return None
    if not scheme or not host or port is None:
        return None
    return (scheme, host, port)


def is_loopback_name(host: typing.Any) -> bool:
    """Whether a host name or address can only mean this machine.

    Args:
        host (str): "localhost", "app.localhost", "127.0.0.1", "::1" (brackets allowed)

    Returns:
        bool: localhost, a name under .localhost, or a loopback address
    """
    text = str(host or '').strip().strip('[]').rstrip('.').lower()
    if text == 'localhost' or text.endswith('.localhost'):
        return True
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    if getattr(address, 'ipv4_mapped', None):
        address = address.ipv4_mapped
    return address.is_loopback


def _first_header(headers: typing.Mapping, name: str) -> str:
    value = headers.get(name)
    # a proxy chain sends "client, proxy1, ..."
    return str(value).split(',')[0].strip() if value else ''


def request_origin(headers: typing.Mapping, scheme: str) -> typing.Optional[tuple]:
    """The origin a request was sent to: its scheme and Host header.

    A reverse proxy's X-Forwarded-Proto and X-Forwarded-Host take their place:
    a browser cannot add them to a request to another site without a CORS
    preflight, which this server never grants to another origin.

    Args:
        headers (dict): request headers
        scheme (str): the connection's scheme, http or https

    Returns:
        tuple: (scheme, host, port), or None without a usable Host header
    """
    proto = _first_header(headers, 'X-Forwarded-Proto').lower() or scheme
    host = _first_header(headers, 'X-Forwarded-Host') or str(headers.get('Host') or '').strip()
    if not host or any(c in host for c in '/?#@\\'):
        return None
    return parse_origin(f"{proto}://{host}")


def proxied_base(headers: typing.Mapping, scheme: str) -> str:
    """The base URL a reverse proxy serves this server at, for the absolute URLs of redirects.

    CherryPy builds a redirect's Location from the connection it sees, so
    behind a proxy that serves HTTPS every redirect would point at http://.

    Args:
        headers (Mapping): request headers (X-Forwarded-Proto, X-Forwarded-Host, Host)
        scheme (str): the connection's scheme

    Returns:
        str: scheme://host[:port], or '' when no proxy header names a usable origin
    """
    if not (_first_header(headers, 'X-Forwarded-Proto') or _first_header(headers, 'X-Forwarded-Host')):
        return ''
    origin = request_origin(headers, scheme)
    if origin is None or origin[0] not in ('http', 'https'):
        return ''
    proto, host, port = origin
    if ':' in host:
        host = f"[{host}]"
    return f"{proto}://{host}" if port == _default_port(proto) else f"{proto}://{host}:{port}"


def cross_origin_refusal(headers: typing.Mapping, scheme: str) -> str:
    """Why a request that changes something must be refused as coming from another origin.

    A browser marks a request with Sec-Fetch-Site, Origin or Referer; a
    request that carries none of them (sfcli, the MCP web backend, curl) is
    no cross-site request and passes.

    Args:
        headers (dict): request headers
        scheme (str): the connection's scheme, http or https

    Returns:
        str: the reason, or '' when the request may go ahead
    """
    site = str(headers.get('Sec-Fetch-Site') or '').strip().lower()
    if site in ('cross-site', 'same-site'):
        return f"it came from a page on another site (Sec-Fetch-Site: {site})"
    if site == 'same-origin':
        return ''

    own = request_origin(headers, scheme)
    origin = headers.get('Origin')
    if origin is not None:
        if parse_origin(origin) is None or parse_origin(origin) != own:
            return f"it came from a page on another origin (Origin: {str(origin)[:100]})"
        return ''

    referer = headers.get('Referer')
    if referer and (parse_origin(referer) is None or parse_origin(referer) != own):
        # the page's address is not repeated: it may carry a token of that site
        return "it came from a page on another origin (Referer)"
    return ''


def allowed_host_names(value: typing.Any) -> tuple:
    """The host names given with sf.py --allowed-hosts (or SPIDERFOOT_ALLOWED_HOSTS).

    Args:
        value: comma-separated names, or a list of them; "*.example.com" stands
            for every name under example.com, and "*" for any name

    Returns:
        tuple: the names in lower case, without a port, brackets or a trailing dot
    """
    if isinstance(value, str):
        value = value.split(',')
    names = []
    for name in value or ():
        name = str(name).strip().lower().rstrip('.')
        if name.startswith('[') and ']' in name:
            name = name[1:name.index(']')]
        elif name.count(':') == 1:
            name = name.split(':')[0]
        if name and name not in names:
            names.append(name)
    return tuple(names)


def host_allowed(name: str, allowed: typing.Iterable) -> bool:
    """Whether a Host name is one of the names given with --allowed-hosts.

    Args:
        name (str): the name from the Host header, in lower case
        allowed (Iterable): names from allowed_host_names

    Returns:
        bool: True for an exact match, a name under a "*." entry, or any name with "*"
    """
    for entry in allowed:
        if entry == '*' or entry == name or (entry.startswith('*.') and name.endswith(entry[1:])):
            return True
    return False


def host_refusal(host_header: typing.Any, scheme: str, allowed: typing.Iterable = ()) -> str:
    """Why a request to a server listening on a loopback address must be refused (DNS rebinding).

    A page on another site whose name the attacker points at 127.0.0.1 reaches
    the server with that name in its Host header, and its scripts could then
    read every answer (saved API keys through /optsraw and /query). Only the
    name tells such a page apart, so any port passes: an SSH tunnel may forward
    another local port (ssh -L 9000:127.0.0.1:5001), and the browser then
    sends Host: localhost:9000. A reverse proxy in front of the server sends
    its own public name, which the operator allows with --allowed-hosts.

    Args:
        host_header (str): the request's Host header
        scheme (str): the connection's scheme, for a Host without a port
        allowed (Iterable): names given with --allowed-hosts (allowed_host_names)

    Returns:
        str: the reason, or '' when the Host names this machine or an allowed name
    """
    text = str(host_header or '').strip()
    parsed = None if not text or any(c in text for c in '/?#@\\') else parse_origin(f"{scheme}://{text}")
    if parsed is None:
        return "it named no host"
    name = parsed[1].strip('[]').rstrip('.').lower()
    if not is_loopback_name(parsed[1]) and not host_allowed(name, allowed):
        return (f"it was sent to {text[:100]}, and this server, listening on a loopback address, only answers "
                "to localhost, a loopback address or a name given with --allowed-hosts. Behind a reverse proxy, "
                f"start sf.py with --allowed-hosts {name[:100]} (or set SPIDERFOOT_ALLOWED_HOSTS)")
    return ''


def same_origin_only(handler: typing.Callable) -> typing.Callable:
    """Refuse a request that changes something when a browser sent it from another origin.

    Wraps a handler of SpiderFootWebUi; CherryPy still reads the handler's own
    parameters (for its 404 on missing ones) from the copied signature.

    Args:
        handler: the page handler

    Returns:
        the guarded handler
    """
    @functools.wraps(handler)
    def guarded(self, *args, **kwargs):
        self.refuseCrossOrigin()
        return handler(self, *args, **kwargs)

    guarded.__signature__ = inspect.signature(handler)
    guarded.state_changing = True
    return guarded


class SweepThrottle:
    """Lets a periodic job run at most once per interval, and never makes a request wait for it.

    Only the decision is taken under the lock; the job itself runs in the
    request that claimed it, while every other request just carries on.
    """

    def __init__(self, interval: float, clock: typing.Callable[[], float] = None) -> None:
        self.interval = float(interval)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._last = None

    def claim(self) -> bool:
        """Whether the job is due now (and, if so, mark it done for this interval).

        Returns:
            bool: run the job
        """
        with self._lock:
            now = self._clock()
            if self._last is not None and now - self._last < self.interval:
                return False
            self._last = now
            return True


def _truthy(value: typing.Any) -> bool:
    """A flag from a query string or form: 1, true, yes or on."""
    if isinstance(value, (list, tuple)):
        return False
    return str(value or '').strip().lower() in ('1', 'true', 'yes', 'on')


_ENTITIES = {'&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#x27;': "'", '&#39;': "'"}


def unescape_html(text: str) -> str:
    """Reverse html.escape() exactly, for values stored pre-escaped.

    Scan names and targets are stored as typed now; scans started by older
    versions hold them HTML-escaped, so pages show both kinds through this
    (as sf.unescape does in static/js/spiderfoot.js) and then escape once.

    Args:
        text (str): text that may hold the five entities html.escape() writes

    Returns:
        str: the text with only those entities decoded
    """
    return re.sub(r'&(?:amp|lt|gt|quot|#x27|#39);', lambda m: _ENTITIES[m.group(0)], str(text or ''))


_AS_NUMBER = re.compile(r'^AS(\d+)$', re.IGNORECASE)


def normalise_target(value: str) -> str:
    """Write a scan target the way SpiderFoot's type detection expects it.

    An autonomous system number is usually written "AS15169"; SpiderFoot only
    recognises the bare number.

    Args:
        value (str): target as typed

    Returns:
        str: the target, with an AS prefix removed from an AS number
    """
    text = str(value or '').strip()
    match = _AS_NUMBER.match(text)
    return match.group(1) if match else text


# Longest scan target accepted (a host name is at most 253 characters).
TARGET_MAX_LENGTH = 255
# Characters no target may hold: controls, line and paragraph separators, and
# invisible format characters (zero-width, bidi overrides), surrogates, private use.
_TARGET_BAD_CATEGORIES = {'Cc', 'Cf', 'Zl', 'Zp', 'Cs', 'Co'}
_NAME_BAD_CATEGORIES = {'Cc', 'Zl', 'Zp'}
_EMAIL = re.compile(r'^[^@\s<>()\[\],;:"\\]+@[^@\s<>()\[\],;:"\\]+\.[^@\s<>()\[\],;:"\\]+$')


def _has_chars_of(text: str, categories: set) -> bool:
    return any(unicodedata.category(ch) in categories for ch in text)


def _valid_ipv4(text: str) -> bool:
    octets = text.split('.')
    return len(octets) == 4 and all(o.isdigit() and int(o) <= 255 for o in octets)


def _check_target_value(target: str, targetType: str) -> str:
    """Return why a target of a detected type is malformed, or '' if it is fine."""
    if targetType == 'IP_ADDRESS':
        return '' if _valid_ipv4(target) else "it is not a valid IPv4 address"
    if targetType == 'NETBLOCK_OWNER':
        address, _, prefix = target.partition('/')
        return '' if _valid_ipv4(address) and int(prefix) <= 32 else "it is not a valid IPv4 netblock"
    if targetType in ('IPV6_ADDRESS', 'NETBLOCKV6_OWNER'):
        try:
            if targetType == 'IPV6_ADDRESS':
                ipaddress.IPv6Address(target)
            else:
                ipaddress.IPv6Network(target, strict=False)
        except ValueError:
            return "it is not a valid IPv6 address" if targetType == 'IPV6_ADDRESS' else "it is not a valid IPv6 netblock"
        return ''
    if targetType == 'BGP_AS_OWNER':
        return '' if 0 < int(target) < 2 ** 32 else "it is not a valid AS number"
    if targetType == 'EMAILADDR':
        return '' if _EMAIL.match(target) else "it is not a valid e-mail address"
    if targetType == 'INTERNET_NAME':
        return '' if len(target) <= 253 and all(len(label) <= 63 for label in target.split('.')) else "it is not a valid host name"
    if targetType in ('HUMAN_NAME', 'USERNAME'):
        return '' if target.strip() else "the name is empty"
    return ''


def parse_scan_target(value: str) -> tuple:
    """Validate a scan target as typed and work out what to scan.

    The target is never HTML-escaped: it is stored and scanned exactly as
    typed (apart from the normalisation below), and every page and export
    escapes it where it is shown.

    Normalisation: surrounding space is dropped, an "AS" prefix is removed from
    an AS number, the quotes around a name or user name are removed,
    cryptocurrency addresses keep their case (it is part of the address), and
    other targets are lower-cased.

    Args:
        value (str): target as typed, with quotes around a human name or user name

    Returns:
        tuple: (target to scan, target type, None), or (None, None, error message)
    """
    if isinstance(value, (list, tuple)):
        # a form or query string with the field twice
        return None, None, "the scan target was given more than once."
    text = normalise_target(value)
    if not text:
        return None, None, "scan target was not specified."
    if _has_chars_of(text, _TARGET_BAD_CATEGORIES):
        return None, None, "the scan target contains control or invisible characters."

    targetType = SpiderFootHelpers.targetTypeFromString(text)
    if targetType is None:
        return None, None, "Unrecognised target type."

    if targetType in ("HUMAN_NAME", "USERNAME"):
        target = text.replace('"', '').strip()
    elif targetType in COINS:
        target = text
    else:
        target = text.lower()

    if len(target) > TARGET_MAX_LENGTH:
        return None, None, f"the scan target is longer than {TARGET_MAX_LENGTH} characters."
    problem = _check_target_value(target, targetType)
    if problem:
        return None, None, f"Invalid scan target: {problem}."
    return target, targetType, None


def parse_stored_target(value: str, seedType: str = None) -> tuple:
    """Work out what to scan again from a target stored by an earlier scan.

    seedType is the type the earlier scan seeded its target as, read from its
    results (SpiderFootDb.scanSeedType). With it the target is scanned again
    as the same type: a user name "12345" stays a USERNAME instead of becoming
    an AS number. Without it (a scan that never got as far as seeding, or one
    stored by an older version) the type is guessed from the text: names are
    stored without their quotes, so a target that is nothing else is tried as
    a name. A target seeded as something other than a name is never taken for
    one: a Bitcoin address that the stricter checks of today refuse (an older
    version took addresses with a wrong checksum) is an error, not a USERNAME
    scan. Scans started before targets were stored as typed hold them
    HTML-escaped (O&#x27;Brien), which is undone.

    Args:
        value (str): seed_target of a scan
        seedType (str): the type of the scan's seed event, if it stored one

    Returns:
        tuple: as parse_scan_target()
    """
    stored = unescape_html(value)
    if seedType in ("HUMAN_NAME", "USERNAME"):
        # validated as a name, scanned as the type it had (a one-word human name stays one)
        target, _, error = parse_scan_target(f'"{stored}"')
        return (None, None, error) if error else (target, seedType, None)
    if seedType in SpiderFootTarget._validTypes:
        target, targetType, error = parse_scan_target(stored)
        if not error and targetType == seedType:
            return target, targetType, None

    target, targetType, error = parse_scan_target(stored)
    if error and seedType in COINS:
        return None, None, f"the stored target is no longer a valid {COINS[seedType].label}."
    if error and '"' not in stored and seedType not in SpiderFootTarget._validTypes:
        quoted = parse_scan_target(f'"{stored}"')
        if not quoted[2]:
            return quoted
    return target, targetType, error


def check_scan_name(value: str) -> tuple:
    """Validate a scan name. It is stored as typed, without surrounding space.

    Args:
        value (str): scan name

    Returns:
        tuple: (name, None) or (None, error message)
    """
    if isinstance(value, (list, tuple)):
        # a form or query string with the field twice
        return None, "the scan name was given more than once."
    name = str(value or '').strip()
    if not name:
        return None, "scan name was not specified."
    if _has_chars_of(name, _NAME_BAD_CATEGORIES):
        return None, "the scan name contains control characters."
    return name, None


def option_values(useropts: dict) -> dict:
    """Option values sent to savesettings or savesettingsraw, as they are stored.

    Values are stored as typed. They are never HTML: pages escape them when
    they render them, and modules need them intact (an API key or user agent
    with < > or ' used to reach the scanner HTML-escaped).

    Args:
        useropts (dict): option name to value, decoded from JSON

    Returns:
        dict: option name to value as text; JSON true and false become '1' and '0', null becomes ''

    Raises:
        TypeError: the options are not a JSON object, or a value is a list or an object
    """
    if not isinstance(useropts, dict):
        raise TypeError("the options are not a JSON object")
    cleanopts = dict()
    for opt, value in useropts.items():
        if value is not None and not isinstance(value, (str, int, float, bool)):
            raise TypeError(f"{opt} is not a single value")
        if isinstance(value, bool):
            value = '1' if value else '0'
        cleanopts[opt] = '' if value is None else str(value)
    return cleanopts


def content_disposition(filename: str) -> str:
    """A Content-Disposition header value for a download named after a scan.

    Scan names are stored as typed, so they can hold quotes, semicolons,
    non-ASCII text or (from older versions) line breaks. The plain filename
    keeps only safe ASCII; filename* carries the full name (RFC 6266).

    Args:
        filename (str): file name, for example "<scan name>-SpiderFoot.csv"

    Returns:
        str: header value
    """
    name = unescape_html(filename)
    fallback = re.sub(r'[^A-Za-z0-9._ -]+', '_', name).strip(' ._') or 'SpiderFoot'
    return f'attachment; filename="{fallback}"; filename*=UTF-8\'\'{quote(name, safe="")}'


_PROPER_NOUNS = {'Bitcoin', 'Ethereum', 'Litecoin', 'Dogecoin', 'Monero', 'Tron', 'Cash', 'Dash',
                 'Javascript', 'JavaScript', 'Java', 'Flash', 'Wikipedia', 'SpiderFoot',
                 'Discord', 'Telegram', 'YouTube', 'Google', 'Bing'}


def sentence_case(text: str) -> str:
    """Write an event type description in sentence case, keeping acronyms.

    "Affiliate - Internet Name" becomes "Affiliate - internet name"; "IP Address"
    becomes "IP address". Mirrors sf.sentence in static/js/spiderfoot.js.

    Args:
        text (str): label in title case

    Returns:
        str: label in sentence case
    """
    seen = []

    def word(match):
        w = match.group(0)
        if not seen:
            seen.append(w)
            return w
        if re.fullmatch(r'[A-Z][a-z]+', w) and w not in _PROPER_NOUNS:
            return w.lower()
        # "E-mail": a lone capital that prefixes a hyphenated word
        if len(w) == 1 and match.string[match.end():match.end() + 1] == '-':
            return w.lower()
        return w

    return re.sub(r'[A-Za-z]+', word, str(text or ''))


# ---------------------------------------------------------------------------
# The scan as a graph, for the graph tab and for API clients (scangraph,
# scangraphnode, scangraphexpand). A node is one distinct (event type, value);
# the root is the scan target; an edge runs from a source event's node to the
# node of an event found from it, named after the module that found it.

GRAPH_LABEL_MAX = 160          # characters of a value sent with every node
GRAPH_VALUE_MAX = 100000       # characters of a value sent by scangraphnode
GRAPH_NODES_MAX = 10000        # ceiling for maxnodes
GRAPH_NEIGHBOURS_MAX = 500     # neighbours listed by scangraphnode
GRAPH_SHARED_MIN = 6           # found from this many elements: a common value
GRAPH_CACHE_SIZE = 4           # scans whose graph stays built between requests
GRAPH_ROOT = 'ROOT'

# Associations, not observations: the child is related to the target, not part of it.
_GRAPH_ASSOCIATION = re.compile(r'^(AFFILIATE_|CO_HOSTED_SITE|SIMILARDOMAIN|SIMILAR_ACCOUNT)')
_GRAPH_HOST_TYPES = re.compile(r'^(INTERNET_NAME|DOMAIN_NAME|AFFILIATE_INTERNET_NAME|AFFILIATE_DOMAIN_NAME|'
                               r'AFFILIATE_DOMAIN_UNREGISTERED|CO_HOSTED_SITE|CO_HOSTED_SITE_DOMAIN|SIMILARDOMAIN|'
                               r'PROVIDER_DNS|PROVIDER_MAIL)(_UNRESOLVED|_HIJACKABLE|_PARENT)?$')
_GRAPH_EMAIL_TYPES = re.compile(r'^(EMAILADDR|AFFILIATE_EMAILADDR)')
_GRAPH_URL_TYPES = re.compile(r'^(LINKED_URL_|URL_|PROVIDER_JAVASCRIPT$)')
# Bounded: the lookahead caps the text at 253 characters and every label ends at a dot.
_GRAPH_HOSTNAME = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$', re.IGNORECASE)  # noqa: DUO138
_GRAPH_SECOND_LEVEL = {'ac', 'av', 'bbs', 'bel', 'biz', 'co', 'com', 'dr', 'edu', 'gen', 'gov', 'info', 'k12', 'ltd',
                       'me', 'mil', 'name', 'net', 'nom', 'or', 'org', 'plc', 'pol', 'sch', 'tel', 'tsk', 'tv', 'web'}
_GRAPH_CATEGORY_RANK = {'INTERNAL': 0, 'ENTITY': 0, 'SUBENTITY': 1, 'DESCRIPTOR': 2, 'DATA': 3}
_GRAPH_SFURL = re.compile(r'</?SFURL>', re.IGNORECASE)
_GRAPH_SPACE = re.compile(r'\s+')


def graph_label(value: str) -> tuple:
    """The text of a value to draw beside its node.

    Args:
        value (str): event data

    Returns:
        tuple: (label, truncated): <SFURL> markers removed, white space
        collapsed, cut to GRAPH_LABEL_MAX characters
    """
    text = _GRAPH_SPACE.sub(' ', _GRAPH_SFURL.sub('', str(value or ''))).strip()
    if len(text) > GRAPH_LABEL_MAX:
        return text[:GRAPH_LABEL_MAX - 1] + '…', True
    return text, False


def graph_node_id(etype: str, value: str) -> str:
    """A short, stable, URL-safe ID for the node of an (event type, value)."""
    digest = hashlib.sha256(f"{etype}\x00{value}".encode('utf-8', 'surrogatepass')).hexdigest()
    return digest[:20]


def registrable_domain(host: str) -> str:
    """The registered domain of a host name, by a small public-suffix heuristic.

    Two labels, or three under a two-letter country code with a common second
    level (example.com.tr, example.co.uk). The scan already resolved what it
    needed; this only groups nodes for the graph's cluster hulls.

    Args:
        host (str): host name

    Returns:
        str: registered domain, or None when host is not a host name
    """
    name = str(host or '').strip().strip('.').lower()
    if not name or not _GRAPH_HOSTNAME.match(name):
        return None
    labels = name.split('.')
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _GRAPH_SECOND_LEVEL:
        return '.'.join(labels[-3:])
    return '.'.join(labels[-2:])


def graph_host_of(etype: str, value: str) -> str:
    """The host name a node's own value names, if any: hosts, e-mail domains, URL hosts."""
    text = str(value or '').strip()
    if _GRAPH_HOST_TYPES.match(etype):
        return text
    if _GRAPH_EMAIL_TYPES.match(etype) and '@' in text:
        return text.rsplit('@', 1)[1]
    if _GRAPH_URL_TYPES.match(etype) and re.match(r'^https?://', text, re.IGNORECASE):
        try:
            return urlsplit(text).hostname
        except ValueError:
            return None
    return None


def graph_time(ts) -> str:
    """Seconds since the epoch as local "YYYY-MM-DD HH:MM:SS", like the other endpoints."""
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
    except (TypeError, ValueError, OverflowError, OSError):
        return None


class ScanGraph:
    """One scan's results as a graph of distinct (event type, value) nodes.

    Built once from scanResultEvent rows, then sliced by depth from the root,
    node count, type and node. Every value is data: nothing here formats HTML.
    """

    def __init__(self, scan_id: str, scan: list, rows: list, module_names: dict = None) -> None:
        """Build the graph.

        Args:
            scan_id (str): scan instance ID
            scan (list): scanInstanceGet row: name, seed target, created, started, ended, status
            rows (list): scanResultEvent(scan_id, 'ALL') rows
            module_names (dict): module ID to display name
        """
        self.scan_id = scan_id
        self.name = unescape_html(scan[0]) if scan else ''
        self.target = unescape_html(scan[1]) if scan else ''
        self.status = scan[5] if scan and len(scan) > 5 else None
        self.module_names = dict(module_names or {})
        self.event_count = len(rows)
        self.descriptions = dict()
        self.nodes = OrderedDict()
        self.edges = OrderedDict()          # (source, target, module) -> edge
        self.children = dict()              # node -> set of child nodes
        self.parents = dict()               # node -> set of parent nodes
        self.touching = dict()              # node -> edges into or out of it
        self._build(rows)

    # ---------------------------------------------------------- building

    def module_name(self, module: str) -> str:
        """Display name of a module, e.g. "DNS Resolver" for sfp_dnsresolve."""
        if not module:
            return 'Unknown'
        if module == 'SpiderFoot UI':
            # SpiderFoot itself, reporting the target it was given
            return 'SpiderFoot'
        name = self.module_names.get(module)
        if name:
            return str(name)
        text = re.sub(r'^sfp_', '', str(module)).replace('_', ' ').strip()
        return text[:1].upper() + text[1:] if text else str(module)

    def _build(self, rows: list) -> None:
        events = dict()
        for row in rows:
            # generated, data, source data, module, type, confidence, visibility, risk,
            # hash, source hash, type description, category, scan, fp, parent fp
            events[row[8]] = row

        root_row = events.get(GRAPH_ROOT)
        root_value = str(root_row[1]) if root_row else self.target
        folded = {('ROOT', root_value)}
        folded_types = []
        for row in rows:
            if row[9] == GRAPH_ROOT and row[4] != 'ROOT' and str(row[1]) == root_value:
                folded.add((row[4], root_value))
                if row[4] not in folded_types:
                    folded_types.append(row[4])

        seed_type = SpiderFootHelpers.targetTypeFromString(self.target) if self.target else None
        if seed_type in folded_types:
            root_type = seed_type
        elif folded_types:
            root_type = folded_types[0]
        else:
            root_type = seed_type or 'ROOT'
        descriptions = {row[4]: row[10] for row in rows}
        categories = {row[4]: row[11] for row in rows}
        self.descriptions = descriptions

        def key_of(row):
            key = (row[4], str(row[1] if row[1] is not None else ''))
            return GRAPH_ROOT if key in folded else graph_node_id(*key)

        root = self._node(GRAPH_ROOT, root_type, descriptions.get(root_type), categories.get(root_type, 'ENTITY'), root_value)
        root['root'] = True
        root['types'] = [root_type] + [t for t in folded_types if t != root_type]

        ids = dict()
        for row in rows:
            node_id = key_of(row)
            ids[row[8]] = node_id
            node = self.nodes.get(node_id) or self._node(node_id, row[4], row[10], row[11], row[1])
            self._absorb(node, row)

        for row in rows:
            node_id = ids[row[8]]
            if row[8] == GRAPH_ROOT:
                continue
            parent_id = ids.get(row[9], GRAPH_ROOT)
            if parent_id == node_id:
                continue
            self._edge(parent_id, node_id, row[3], row[4])

        self._depths()
        self._clusters()

    def _node(self, node_id: str, etype: str, descr: str, category: str, value) -> dict:
        value = str(value if value is not None else '')
        label, cut = graph_label(value)
        node = {
            'id': node_id, 'type': etype, 'descr': descr or etype, 'category': category or 'ENTITY',
            'value': value, 'label': label, 'cut': cut, 'modules': dict(), 'events': 0, 'fpEvents': 0,
            'first': None, 'last': None, 'risk': 0, 'confidence': 0, 'visibility': 0, 'hashes': [],
            'depth': None, 'cluster': None, 'shared': False,
        }
        self.nodes[node_id] = node
        self.children[node_id] = set()
        self.parents[node_id] = set()
        self.touching[node_id] = []
        return node

    @staticmethod
    def _absorb(node: dict, row) -> None:
        node['events'] += 1
        if row[13]:
            node['fpEvents'] += 1
        if row[3]:
            node['modules'][row[3]] = node['modules'].get(row[3], 0) + 1
        when = row[0]
        if when is not None:
            node['first'] = when if node['first'] is None else min(node['first'], when)
            node['last'] = when if node['last'] is None else max(node['last'], when)
        node['risk'] = max(node['risk'], row[7] or 0)
        node['confidence'] = max(node['confidence'], row[5] or 0)
        node['visibility'] = max(node['visibility'], row[6] or 0)
        if len(node['hashes']) < 20:
            node['hashes'].append(row[8])

    def _edge(self, source: str, target: str, module: str, child_type: str) -> None:
        key = (source, target, module or '')
        edge = self.edges.get(key)
        if edge is None:
            edge = {
                'source': source, 'target': target, 'module': module or '', 'relation': self.module_name(module),
                'derived': bool(_GRAPH_ASSOCIATION.match(child_type or '')), 'count': 0,
            }
            self.edges[key] = edge
            self.touching[source].append(edge)
            self.touching[target].append(edge)
        edge['count'] += 1
        self.children[source].add(target)
        self.parents[target].add(source)

    def _depths(self) -> None:
        """Distance from the root along the direction of discovery."""
        self.nodes[GRAPH_ROOT]['depth'] = 0
        queue = deque([GRAPH_ROOT])
        while queue:
            current = queue.popleft()
            depth = self.nodes[current]['depth'] + 1
            for child in self.children[current]:
                if self.nodes[child]['depth'] is None:
                    self.nodes[child]['depth'] = depth
                    queue.append(child)
        # A source event outside the scan's results would leave its children
        # unreachable; they hang off the root instead.
        for node_id, node in self.nodes.items():
            if node['depth'] is None:
                node['depth'] = 1
                self.children[GRAPH_ROOT].add(node_id)
                self.parents[node_id].add(GRAPH_ROOT)
                key = (GRAPH_ROOT, node_id, '')
                if key not in self.edges:
                    edge = {'source': GRAPH_ROOT, 'target': node_id, 'module': '', 'relation': 'Unknown',
                            'derived': False, 'count': 1}
                    self.edges[key] = edge
                    self.touching[GRAPH_ROOT].append(edge)
                    self.touching[node_id].append(edge)

    def _clusters(self) -> None:
        """Group nodes by registered domain for the hulls.

        A node takes the domain its own value names (a host, an e-mail domain,
        a URL host); otherwise the one cluster all its sources share. A value
        found from several clusters, or from many elements, is a common value
        (shared) and belongs to none.
        """
        root = self.nodes[GRAPH_ROOT]
        root['cluster'] = registrable_domain(root['value']) if root['type'] != 'ROOT' else None
        for node in sorted(self.nodes.values(), key=lambda n: n['depth']):
            if node['id'] == GRAPH_ROOT:
                continue
            own = registrable_domain(graph_host_of(node['type'], node['value']))
            if own:
                node['cluster'] = own
                continue
            parents = self.parents[node['id']]
            clusters = {self.nodes[p]['cluster'] for p in parents if self.nodes[p]['cluster']}
            if len(clusters) > 1 or len(parents) >= GRAPH_SHARED_MIN:
                node['shared'] = True
            elif len(clusters) == 1:
                node['cluster'] = clusters.pop()

    # ---------------------------------------------------------- reading

    def degree(self, node_id: str) -> int:
        return len(self.children[node_id] | self.parents[node_id])

    def type_label(self, node: dict) -> str:
        return sentence_case(node['descr'] or node['type'])

    def payload_node(self, node: dict) -> dict:
        """A node as the graph endpoints send it; value is the display label."""
        modules = sorted(node['modules'].items(), key=lambda item: (-item[1], item[0]))
        out = {
            'id': node['id'],
            'type': node['type'],
            'typeLabel': self.type_label(node),
            'category': node['category'],
            'value': node['label'],
            'valueTruncated': node['cut'],
            'length': len(node['value']),
            'module': modules[0][0] if modules else None,
            'modules': [m for m, _ in modules],
            'firstSeen': graph_time(node['first']) if node['first'] is not None else None,
            'lastSeen': graph_time(node['last']) if node['last'] is not None else None,
            'fp': bool(node['events']) and node['fpEvents'] == node['events'],
            'risk': node['risk'],
            'events': node['events'],
            'degree': self.degree(node['id']),
            'depth': node['depth'],
            'cluster': node['cluster'],
            'shared': node['shared'],
        }
        if node['id'] == GRAPH_ROOT:
            out['root'] = True
            out['types'] = list(node.get('types') or [node['type']])
        return out

    @staticmethod
    def payload_edge(edge: dict) -> dict:
        return {
            'source': edge['source'], 'target': edge['target'], 'relation': edge['relation'],
            'module': edge['module'], 'derived': edge['derived'], 'count': edge['count'],
        }

    def _is_fp(self, node: dict) -> bool:
        return bool(node['events']) and node['fpEvents'] == node['events'] and node['id'] != GRAPH_ROOT

    def _clusters_payload(self, node_ids) -> list:
        sizes = dict()
        for node in self.nodes.values():
            if node['cluster']:
                sizes[node['cluster']] = sizes.get(node['cluster'], 0) + 1
        used = sorted({self.nodes[n]['cluster'] for n in node_ids if self.nodes[n]['cluster']})
        return [{'id': c, 'label': c, 'size': sizes.get(c, 0)} for c in used]

    def _scan_payload(self) -> dict:
        return {'id': self.scan_id, 'name': self.name, 'target': self.target, 'status': self.status}

    def slice(self, depth: int, max_nodes: int, types: set = None, filter_fp: bool = False) -> dict:  # noqa: A003 - a method, not shadowing the builtin
        """The part of the graph within depth of the root, pruned to max_nodes.

        Nodes are kept nearest the root first, then by degree, entities before
        descriptors before raw data, so every kept node's sources are kept too.
        With types, only those types are kept (the root always), and an edge
        runs from each kept node to its nearest kept ancestors.

        Args:
            depth (int): hops from the root
            max_nodes (int): node limit
            types (set): event types to keep, or None for all
            filter_fp (bool): leave out nodes marked as false positives

        Returns:
            dict: the scangraph response
        """
        def wanted(node):
            if node['id'] == GRAPH_ROOT:
                return True
            if filter_fp and self._is_fp(node):
                return False
            if types and node['type'] not in types:
                return False
            return True

        within = [n for n in self.nodes.values() if n['depth'] <= depth and wanted(n)]
        within.sort(key=lambda n: (n['id'] != GRAPH_ROOT, n['depth'], -self.degree(n['id']),
                                   _GRAPH_CATEGORY_RANK.get(n['category'], 2), n['label']))
        kept = within[:max_nodes]
        kept_ids = {n['id'] for n in kept}

        links = []
        if types or filter_fp:
            links = self._collapsed_links(kept_ids, wanted)
        else:
            for edge in self.edges.values():
                if edge['source'] in kept_ids and edge['target'] in kept_ids:
                    links.append(self.payload_edge(edge))

        return {
            'scan': self._scan_payload(),
            'root': GRAPH_ROOT,
            'depth': depth,
            'maxNodes': max_nodes,
            'types': sorted(types) if types else None,
            'nodes': [self.payload_node(n) for n in kept],
            'links': links,
            'clusters': self._clusters_payload(kept_ids),
            'truncated': len(within) > len(kept),
            'totals': {
                'nodes': len(self.nodes),
                'links': len(self.edges),
                'events': self.event_count,
                'withinDepth': len(within),
            },
        }

    def _collapsed_links(self, kept_ids: set, wanted) -> list:
        """Edges between kept nodes, bridging nodes that were filtered out."""
        memo = dict()

        def kept_sources(node_id, seen):
            # nearest kept ancestors of node_id, as {ancestor: edge into the first hop}
            if node_id in memo:
                return memo[node_id]
            found = dict()
            for parent in self.parents[node_id]:
                if parent in kept_ids:
                    found.setdefault(parent, None)
                elif parent not in seen and wanted(self.nodes[parent]) is False:
                    for ancestor in kept_sources(parent, seen | {parent}):
                        found.setdefault(ancestor, parent)
            memo[node_id] = found
            return found

        links = []
        seen_keys = set()
        for edge in self.edges.values():
            if edge['source'] in kept_ids and edge['target'] in kept_ids:
                links.append(self.payload_edge(edge))
                seen_keys.add((edge['source'], edge['target']))
        for node_id in kept_ids:
            for ancestor, via in kept_sources(node_id, {node_id}).items():
                if via is None or (ancestor, node_id) in seen_keys or ancestor == node_id:
                    continue
                seen_keys.add((ancestor, node_id))
                into = next((e for e in self.touching[node_id] if e['source'] == via), None)
                links.append({
                    'source': ancestor, 'target': node_id,
                    'relation': into['relation'] if into else 'Unknown',
                    'module': into['module'] if into else '',
                    'derived': into['derived'] if into else False,
                    'count': into['count'] if into else 1,
                    'via': self.nodes[via]['type'],
                })
        return links

    def neighbours(self, node_id: str) -> list:
        """(neighbour ID, direction, edge) for every edge touching node_id."""
        out = []
        for edge in self.touching.get(node_id, []):
            if edge['source'] == node_id:
                out.append((edge['target'], 'out', edge))
            else:
                out.append((edge['source'], 'in', edge))
        return out

    def detail(self, node_id: str) -> dict:
        """Everything about one node, with its full value: the scangraphnode response."""
        node = self.nodes[node_id]
        out = self.payload_node(node)
        value = node['value']
        out['value'] = value[:GRAPH_VALUE_MAX]
        out['valueTruncated'] = len(value) > GRAPH_VALUE_MAX
        out['label'] = node['label']
        out['modules'] = [
            {'id': m, 'name': self.module_name(m), 'events': n}
            for m, n in sorted(node['modules'].items(), key=lambda item: (-item[1], item[0]))
        ]
        out['confidence'] = node['confidence']
        out['visibility'] = node['visibility']
        out['hashes'] = list(node['hashes'])
        if node_id == GRAPH_ROOT:
            out['typeLabels'] = [sentence_case(self._descr(t)) for t in out.get('types', [])]

        rows = []
        for other, direction, edge in self.neighbours(node_id):
            peer = self.nodes[other]
            rows.append({
                'id': other, 'type': peer['type'], 'typeLabel': self.type_label(peer), 'value': peer['label'],
                'valueTruncated': peer['cut'], 'direction': direction, 'relation': edge['relation'],
                'module': edge['module'], 'derived': edge['derived'], 'shared': peer['shared'],
                'fp': self._is_fp(peer), 'degree': self.degree(other), 'root': other == GRAPH_ROOT,
            })
        rows.sort(key=lambda r: (r['direction'] != 'in', r['typeLabel'], r['value']))
        out['sources'] = [{k: r[k] for k in ('id', 'type', 'typeLabel', 'value', 'relation', 'module')}
                          for r in rows if r['direction'] == 'in']
        out['neighbourTotal'] = len(rows)
        out['neighbours'] = rows[:GRAPH_NEIGHBOURS_MAX]
        out['scan'] = self._scan_payload()
        return out

    def _descr(self, etype: str) -> str:
        return self.descriptions.get(etype) or etype

    def expand(self, node_id: str, limit: int) -> dict:
        """A node and its neighbours as nodes and links: the scangraphexpand response."""
        found = dict()
        for other, _direction, edge in self.neighbours(node_id):
            found.setdefault(other, []).append(edge)
        ranked = sorted(found, key=lambda n: (-self.degree(n), self.nodes[n]['label']))
        chosen = ranked[:limit]
        ids = [node_id] + [n for n in chosen if n != node_id]
        links = [self.payload_edge(e) for n in chosen for e in found[n]]
        return {
            'scan': self._scan_payload(),
            'node': node_id,
            'nodes': [self.payload_node(self.nodes[n]) for n in ids],
            'links': links,
            'clusters': self._clusters_payload(ids),
            'total': len(found),
            'truncated': len(found) > len(chosen),
        }


class SpiderFootWebUi:
    """SpiderFoot web interface."""

    lookup = TemplateLookup(directories=[''], default_filters=TEMPLATE_FILTERS, input_encoding='utf-8')
    defaultConfig = dict()
    config = dict()
    docroot = ''

    def __init__(self: 'SpiderFootWebUi', web_config: dict, config: dict, loggingQueue: 'logging.handlers.QueueListener' = None) -> None:
        """Initialize web server.

        Args:
            web_config (dict): config settings for web interface: root path, and the
                host and port it listens on (a loopback host turns on the Host check)
            config (dict): SpiderFoot config
            loggingQueue: the process's log queue (sf.py's); without one, this
                instance starts a log listener of its own, which close() stops

        Raises:
            TypeError: arg type is invalid
            ValueError: arg value is invalid
        """
        # The settings form's CSRF token, for the life of this server process.
        # It used to be None until Settings was first opened, and "None" matched it.
        self.token = secrets.token_urlsafe(32)
        self._logListener = None
        self._logHandler = None
        self._ownLoggingQueue = False

        if not isinstance(config, dict):
            raise TypeError(f"config is {type(config)}; expected dict()")
        if not config:
            raise ValueError("config is empty")

        if not isinstance(web_config, dict):
            raise TypeError(f"web_config is {type(web_config)}; expected dict()")
        if not config:
            raise ValueError("web_config is empty")

        self.docroot = web_config.get('root', '/').rstrip('/')
        self._graphs = OrderedDict()
        self._graphs_lock = threading.Lock()

        # 'config' supplied will be the defaults, let's supplement them
        # now with any configuration which may have previously been saved.
        self.defaultConfig = deepcopy(config)
        dbh = SpiderFootDb(self.defaultConfig, init=True)
        sf = SpiderFoot(self.defaultConfig)
        self.config = sf.configUnserialize(saved_settings(dbh.configGet()), self.defaultConfig)

        # Set up logging
        if loggingQueue is None:
            self.loggingQueue = mp.Queue()
            self._ownLoggingQueue = True
            self._logListener = logListenerSetup(self.loggingQueue, self.config)
        else:
            self.loggingQueue = loggingQueue
        root_logger = logging.getLogger("spiderfoot")
        handlers_before = list(root_logger.handlers)
        logWorkerSetup(self.loggingQueue)
        # the queue handler this instance attached, if the process had none yet
        self._logHandler = next((h for h in root_logger.handlers if h not in handlers_before), None)
        self.log = logging.getLogger(f"spiderfoot.{__name__}")

        # Bound to a loopback address, the server answers only requests sent
        # to a loopback name or address, at any port (refuseForeignHost).
        listen_host = web_config.get('host')
        self.allowedHosts = allowed_host_names(web_config.get('allowed_hosts'))
        self.hostCheck = bool(listen_host) and is_loopback_name(listen_host) and '*' not in self.allowedHosts
        self._cp_config = {'hooks.on_start_resource': self.startResource}

        # Scans left active by a scanner that died (a restart, kill -9) end
        # here; a scanner that is alive, or whose liveness is unknown, keeps
        # its scan as it is. A scanner that dies later is found by the reads
        # that sweep again (sweepOrphans), at most every ORPHAN_SWEEP_INTERVAL
        # seconds: one web UI runs per process, so this is per process.
        self._orphanSweep = SweepThrottle(ORPHAN_SWEEP_INTERVAL)
        self.sweepOrphans(dbh)

        cherrypy.config.update({
            'error_page.401': self.error_page_401,
            'error_page.403': self.error_page_403,
            'error_page.404': self.error_page_404,
            'request.error_response': self.error_page
        })

        csp = (
            secure.ContentSecurityPolicy()
            .default_src("'self'")
            .script_src("'self'")
            .style_src("'self'", "'unsafe-inline'")
            .base_uri("'self'")
            .connect_src("'self'", "data:")
            .frame_src("'self'", 'data:')
            .img_src("'self'", "data:")
        )

        # same-origin, not no-referrer: under no-referrer browsers send
        # "Origin: null" with the UI's own form posts, which refuseCrossOrigin
        # cannot tell from another site's; no other origin gets a Referer.
        secure_headers = secure.Secure(
            server=secure.Server().set("server"),
            cache=secure.CacheControl().must_revalidate(),
            csp=csp,
            referrer=secure.ReferrerPolicy().same_origin(),
        )

        cherrypy.config.update({
            "tools.response_headers.on": True,
            "tools.response_headers.headers": secure_headers.framework.cherrypy()
        })

    def error_page(self: 'SpiderFootWebUi') -> None:
        """Error page."""
        cherrypy.response.status = 500

        if self.config.get('_debug'):
            cherrypy.response.body = _cperror.get_error_page(status=500, traceback=_cperror.format_exc())
        else:
            cherrypy.response.body = b"<html><body>Error</body></html>"

    def error_page_401(self: 'SpiderFootWebUi', status: str, message: str, traceback: str, version: str) -> str:
        """Unauthorized access HTTP 401 error page.

        Args:
            status (str): HTTP response status code and message
            message (str): Error message
            traceback (str): Error stack trace
            version (str): CherryPy version

        Returns:
            str: HTML response
        """
        return ""

    def close(self: 'SpiderFootWebUi') -> None:
        """Stop the log listener this instance started and detach its log handler.

        sf.py never needs this (it passes its own queue and the server runs
        until the process ends); tests do, as every instance would otherwise
        leave a listener thread, its open log files and a queue handler behind.
        Safe to call more than once, and on an instance whose __init__ raised.
        """
        # The handler goes first, so nothing is put on the queue once the
        # listener has drained it: join_thread() below then never waits on
        # records nobody reads.
        handler, self._logHandler = getattr(self, '_logHandler', None), None
        if handler is not None:
            logging.getLogger("spiderfoot").removeHandler(handler)
            with suppress(Exception):
                handler.close()
        listener, self._logListener = getattr(self, '_logListener', None), None
        if listener is not None:
            stop_listener(listener)
            for handler in getattr(listener, 'handlers', ()):
                with suppress(Exception):
                    handler.close()
        if getattr(self, '_ownLoggingQueue', False):
            self._ownLoggingQueue = False
            with suppress(Exception):
                self.loggingQueue.close()
                self.loggingQueue.join_thread()

    def refuseCrossOrigin(self: 'SpiderFootWebUi') -> None:
        """Refuse the current request when a browser sent it from another origin (CSRF).

        Every handler that changes something calls this first (same_origin_only).

        Raises:
            HTTPError: 403, with the reason
        """
        request = cherrypy.request
        refusal = cross_origin_refusal(request.headers, request.scheme or 'http')
        if refusal:
            self.log.warning(f"Refused {request.path_info}: {refusal}.")
            raise cherrypy.HTTPError(403, f"SpiderFoot refused this request because {refusal}. "
                                          "Settings, scans and results can only be changed from SpiderFoot's own pages.")

    def startResource(self: 'SpiderFootWebUi') -> None:
        """Runs before every request: the Host check, then the base URL a reverse proxy serves this server at.

        Raises:
            HTTPError: 403, from refuseForeignHost
        """
        self.refuseForeignHost()
        request = cherrypy.request
        base = proxied_base(request.headers, request.scheme or 'http')
        if base:
            request.base = base

    def refuseForeignHost(self: 'SpiderFootWebUi') -> None:
        """Refuse a request whose Host is not this machine, on a server bound to a loopback address (DNS rebinding).

        Runs before every request of this server (reads and static files too)
        when it listens on a loopback address.

        Raises:
            HTTPError: 403, with the reason
        """
        if not self.hostCheck:
            return
        request = cherrypy.request
        refusal = host_refusal(request.headers.get('Host'), request.scheme or 'http', self.allowedHosts)
        if refusal:
            self.log.warning(f"Refused {request.path_info}: {refusal}.")
            raise cherrypy.HTTPError(403, f"SpiderFoot refused this request because {refusal}.")

    def tokenRefusal(self: 'SpiderFootWebUi', token: typing.Any) -> str:
        """Why a settings form's CSRF token is refused, or '' when it is this server's.

        Args:
            token: the token sent

        Returns:
            str: message for the error response; it never repeats the token
        """
        if not isinstance(token, str) or not token:
            return "Invalid token: the request carried none. Open Settings and save from there."
        if not hmac.compare_digest(token.encode('utf-8', 'replace'), self.token.encode('utf-8')):
            return "Invalid token: open Settings again and save from there."
        return ''

    def error_page_403(self: 'SpiderFootWebUi', status: str, message: str, traceback: str, version: str) -> str:
        """Forbidden page 403: JSON for clients that ask for it, else the error page.

        Args:
            status (str): HTTP response status code and message
            message (str): why the request was refused
            traceback (str): Error stack trace
            version (str): CherryPy version

        Returns:
            str: response body
        """
        if 'application/json' in (cherrypy.request.headers.get('Accept') or ''):
            cherrypy.response.headers['Content-Type'] = 'application/json; charset=utf-8'
            return json.dumps({'error': {'http_status': '403', 'message': str(message or 'Forbidden')}})
        cherrypy.response.headers['Content-Type'] = 'text/html;charset=utf-8'
        return self.render('error.tmpl', message=str(message or 'Forbidden'), status=status, title='Refused')

    def error_page_404(self: 'SpiderFootWebUi', status: str, message: str, traceback: str, version: str) -> str:
        """Not found error page 404.

        Args:
            status (str): HTTP response status code and message
            message (str): Error message
            traceback (str): Error stack trace
            version (str): CherryPy version

        Returns:
            str: HTTP response template
        """
        # CherryPy drops Content-Type before it calls an error page handler;
        # without a charset, clients other than browsers read the UTF-8 as Latin-1.
        cherrypy.response.headers['Content-Type'] = 'text/html;charset=utf-8'
        return self.render('error.tmpl', message='Not found', status=status, title='Not found')

    def jsonify_error(self: 'SpiderFootWebUi', status: str, message: str) -> dict:
        """Jsonify error response.

        Args:
            status (str): HTTP response status code and message
            message (str): Error message

        Returns:
            dict: HTTP error response template
        """
        cherrypy.response.headers['Content-Type'] = 'application/json'
        cherrypy.response.status = status
        return {
            'error': {
                'http_status': status,
                'message': message,
            }
        }

    def error(self: 'SpiderFootWebUi', message: str) -> None:
        """Show generic error page with error message.

        Args:
            message (str): error message

        Returns:
            None
        """
        return self.render('error.tmpl', message=message, title='Error')

    def render(self: 'SpiderFootWebUi', template: str, **kwargs) -> str:
        """Render a page template with HTML escaping on by default.

        Args:
            template (str): file name in spiderfoot/templates
            kwargs: template variables; docroot and version are added

        Returns:
            str: HTML
        """
        kwargs.setdefault('docroot', self.docroot)
        kwargs.setdefault('version', __version__)
        templ = Template(filename=f'spiderfoot/templates/{template}', lookup=self.lookup,  # noqa: S702 - default_filters ['h'] escapes every ${}
                         default_filters=TEMPLATE_FILTERS, input_encoding='utf-8')
        return templ.render(**kwargs)

    def scanConfig(self: 'SpiderFootWebUi') -> dict:
        """Snapshot the configuration for a scan process.

        The scanner imports each module by name and reads only its options, so the
        live module instances stay behind. Pickling them into the spawned process
        made it fail, and Process.start() block for good, whenever a module file
        changed after the server started.

        Returns:
            dict: deep copy of the configuration without module instances
        """
        modules = self.config.get('__modules__') or {}
        cfg = deepcopy({k: v for k, v in self.config.items() if k != '__modules__'})
        cfg['__modules__'] = deepcopy({
            name: {key: value for key, value in info.items() if key != 'object'}
            for name, info in modules.items()
        })
        return cfg

    def waitForScan(self: 'SpiderFootWebUi', dbh: 'SpiderFootDb', scanId: str, process: 'mp.Process') -> bool:
        """Wait until a scan process has created its scan, or has died.

        Args:
            dbh (SpiderFootDb): database handle
            scanId (str): scan instance ID
            process (mp.Process): the scanner process

        Returns:
            bool: the scan exists
        """
        while dbh.scanInstanceGet(scanId) is None:
            if process is not None and not process.is_alive():
                # it may have written the scan just before exiting
                return dbh.scanInstanceGet(scanId) is not None
            self.log.info("Waiting for the scan to initialize...")
            time.sleep(1)
        return True

    def startScanProcess(self: 'SpiderFootWebUi', dbh: 'SpiderFootDb', scanname: str, scantarget: str, targetType: str, modlist: list, cfg: dict) -> tuple:
        """Start a scanner process and wait until it has created its scan.

        Args:
            dbh (SpiderFootDb): database handle
            scanname (str): scan name, as typed
            scantarget (str): target from parse_scan_target()
            targetType (str): its type
            modlist (list): modules to run
            cfg (dict): configuration snapshot from scanConfig()

        Returns:
            tuple: (scan ID, None), or (scan ID, error message)
        """
        scanId = SpiderFootHelpers.genScanInstanceId()
        try:
            p = mp.Process(target=startSpiderFootScanner, args=(self.loggingQueue, scanname, scanId, scantarget, targetType, modlist, cfg))
            p.daemon = True
            p.start()
        except Exception as e:
            self.log.error(f"[-] Scan [{scanId}] failed: {e}")
            return scanId, f"[-] Scan [{scanId}] failed: {e}"

        if not self.waitForScan(dbh, scanId, p):
            return scanId, f"[-] Scan [{scanId}] failed to start. The log of the SpiderFoot server says why."
        return scanId, None

    def searchBase(self: 'SpiderFootWebUi', id: str = None, eventType: str = None, value: str = None,
                   escape: bool = True) -> list:
        """Search.

        Args:
            id (str): scan ID
            eventType (str): event type to search
            value (str): value to search for: exact, with * wildcards, or a /regular expression/
            escape (bool): HTML-escape the data and source data columns, the shape /search
                has always answered with (the UI, sfcli and the MCP web backend decode it
                again); the exports ask for the values as stored

        Returns:
            list: search results
        """
        retdata = []

        if not id and not eventType and not value:
            return retdata

        if not value:
            value = ''

        regex = ""
        if value.startswith("/") and value.endswith("/"):
            regex = value[1:len(value) - 1]
            value = ""

        value = value.replace('*', '%')
        if value in [None, ""] and regex in [None, ""]:
            value = "%"
            regex = ""

        dbh = SpiderFootDb(self.config)
        criteria = {
            'scan_id': id or '',
            'type': eventType or '',
            'value': value or '',
            'regex': regex or '',
        }

        try:
            data = dbh.search(criteria)
        except Exception:
            return retdata

        for row in data:
            lastseen = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[0]))
            escapeddata = html.escape(row[1]) if escape else row[1]
            escapedsrc = html.escape(row[2]) if escape else row[2]
            retdata.append([lastseen, escapeddata, escapedsrc,
                            row[3], row[5], row[6], row[7], row[8], row[10],
                            row[11], row[4], row[13], row[14]])

        return retdata

    def buildExcel(self: 'SpiderFootWebUi', data: list, columnNames: list, sheetNameIndex: int = 0) -> str:
        """Convert supplied raw data into GEXF (Graph Exchange XML Format) format (e.g. for Gephi).

        Args:
            data (list): Scan result as list
            columnNames (list): column names
            sheetNameIndex (int): TBD

        Returns:
            str: Excel workbook
        """
        rowNums = dict()
        workbook = openpyxl.Workbook()
        defaultSheet = workbook.active
        columnNames.pop(sheetNameIndex)
        allowed_sheet_chars = string.ascii_uppercase + string.digits + '_'
        for row in data:
            sheetName = "".join([c for c in str(row.pop(sheetNameIndex)) if c.upper() in allowed_sheet_chars])
            try:
                sheet = workbook[sheetName]
            except KeyError:
                # Create sheet
                workbook.create_sheet(sheetName)
                sheet = workbook[sheetName]
                # Write headers
                for col_num, column_title in enumerate(columnNames, 1):
                    cell = sheet.cell(row=1, column=col_num)
                    cell.value = column_title
                rowNums[sheetName] = 2

            # Write row. openpyxl makes any text starting with "=" a formula;
            # scan names and results are data, so they stay text.
            for col_num, cell_value in enumerate(row, 1):
                cell = sheet.cell(row=rowNums[sheetName], column=col_num)
                if isinstance(cell_value, str):
                    # Control characters such as \x0b cannot be stored in a workbook
                    cell_value = ILLEGAL_CHARACTERS_RE.sub('', cell_value)
                cell.value = cell_value
                if cell.data_type == 'f':
                    cell.data_type = 's'

            rowNums[sheetName] += 1

        if rowNums:
            workbook.remove(defaultSheet)

        # Sort sheets alphabetically
        workbook._sheets.sort(key=lambda ws: ws.title)

        # Save workbook
        with BytesIO() as f:
            workbook.save(f)
            f.seek(0)
            return f.read()

    #
    # USER INTERFACE PAGES
    #

    @cherrypy.expose
    def scanexportlogs(self: 'SpiderFootWebUi', id: str, dialect: str = "excel") -> bytes:
        """Get scan log

        Args:
            id (str): scan ID
            dialect (str): CSV dialect (default: excel)

        Returns:
            bytes: scan logs in CSV format
        """
        dbh = SpiderFootDb(self.config)

        try:
            data = dbh.scanLogs(id, None, None, True)
        except Exception:
            return self.error("Scan ID not found.")

        if not data:
            if id and dbh.scanInstanceGet(id):
                return self.error("This scan has no log lines to download yet.")
            return self.error("Scan ID not found.")

        fileobj = StringIO()
        parser = csv_export_writer(fileobj, dialect)
        parser.writerow(["Date", "Component", "Type", "Event", "Event ID"])
        for row in data:
            parser.writerow([
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[0] / 1000)),
                str(row[1]),
                str(row[2]),
                str(row[3]),
                row[4]
            ])

        cherrypy.response.headers['Content-Disposition'] = f"attachment; filename=SpiderFoot-{id}.log.csv"
        cherrypy.response.headers['Content-Type'] = "application/csv"
        cherrypy.response.headers['Pragma'] = "no-cache"
        return fileobj.getvalue().encode('utf-8')

    @cherrypy.expose
    def scancorrelationsexport(self: 'SpiderFootWebUi', id: str, filetype: str = "csv", dialect: str = "excel") -> str:
        """Get scan correlation data in CSV or Excel format.

        Args:
            id (str): scan ID
            filetype (str): type of file ("xlsx|excel" or "csv")
            dialect (str): CSV dialect (default: excel)

        Returns:
            str: results in CSV or Excel format
        """
        dbh = SpiderFootDb(self.config)

        try:
            scaninfo = dbh.scanInstanceGet(id)
            scan_name = scaninfo[0]
        except Exception:
            return json.dumps(["ERROR", "Could not retrieve info for scan."]).encode('utf-8')

        try:
            correlations = dbh.scanCorrelationList(id)
        except Exception:
            return json.dumps(["ERROR", "Could not retrieve correlations for scan."]).encode('utf-8')

        headings = ["Rule Name", "Correlation", "Risk", "Description"]

        if filetype.lower() in ["xlsx", "excel"]:
            rows = []
            # One sheet per rule, named after its ID (sheet names are short and
            # limited to letters, digits and underscores).
            for row in correlations:
                correlation = row[1]
                rule_id = row[2]
                rule_risk = row[3]
                rule_description = row[5]
                rows.append([rule_id, correlation, rule_risk, rule_description])

            if scan_name:
                fname = f"{scan_name}-SpiderFoot-correlations.xlsx"
            else:
                fname = "SpiderFoot-correlations.xlsx"

            cherrypy.response.headers['Content-Disposition'] = content_disposition(fname)
            cherrypy.response.headers['Content-Type'] = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            cherrypy.response.headers['Pragma'] = "no-cache"
            return self.buildExcel(rows, headings, sheetNameIndex=0)

        if filetype.lower() == 'csv':
            fileobj = StringIO()
            parser = csv_export_writer(fileobj, dialect)
            parser.writerow(headings)

            for row in correlations:
                correlation = row[1]
                rule_name = row[4]
                rule_risk = row[3]
                rule_description = row[5]
                parser.writerow([rule_name, correlation, rule_risk, rule_description])

            if scan_name:
                fname = f"{scan_name}-SpiderFoot-correlations.csv"
            else:
                fname = "SpiderFoot-correlations.csv"

            cherrypy.response.headers['Content-Disposition'] = content_disposition(fname)
            cherrypy.response.headers['Content-Type'] = "application/csv"
            cherrypy.response.headers['Pragma'] = "no-cache"
            return fileobj.getvalue().encode('utf-8')

        return self.error("Invalid export filetype.")

    @cherrypy.expose
    def scaneventresultexport(self: 'SpiderFootWebUi', id: str, type: str, filetype: str = "csv", dialect: str = "excel") -> str:
        """Get scan event result data in CSV or Excel format

        Args:
            id (str): scan ID
            type (str): TBD
            filetype (str): type of file ("xlsx|excel" or "csv")
            dialect (str): CSV dialect (default: excel)

        Returns:
            str: results in CSV or Excel format
        """
        dbh = SpiderFootDb(self.config)
        data = dbh.scanResultEvent(id, type)

        if filetype.lower() in ["xlsx", "excel"]:
            rows = []
            for row in data:
                if row[4] == "ROOT":
                    continue
                lastseen = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[0]))
                datafield = str(row[1]).replace("<SFURL>", "").replace("</SFURL>", "")
                rows.append([lastseen, str(row[4]), str(row[3]), str(row[2]), row[13], datafield])

            fname = "SpiderFoot.xlsx"
            cherrypy.response.headers['Content-Disposition'] = f"attachment; filename={fname}"
            cherrypy.response.headers['Content-Type'] = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            cherrypy.response.headers['Pragma'] = "no-cache"
            return self.buildExcel(rows, ["Updated", "Type", "Module", "Source",
                                   "F/P", "Data"], sheetNameIndex=1)

        if filetype.lower() == 'csv':
            fileobj = StringIO()
            parser = csv_export_writer(fileobj, dialect)
            parser.writerow(["Updated", "Type", "Module", "Source", "F/P", "Data"])
            for row in data:
                if row[4] == "ROOT":
                    continue
                lastseen = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[0]))
                datafield = str(row[1]).replace("<SFURL>", "").replace("</SFURL>", "")
                parser.writerow([lastseen, str(row[4]), str(row[3]), str(row[2]), row[13], datafield])

            fname = "SpiderFoot.csv"
            cherrypy.response.headers['Content-Disposition'] = f"attachment; filename={fname}"
            cherrypy.response.headers['Content-Type'] = "application/csv"
            cherrypy.response.headers['Pragma'] = "no-cache"
            return fileobj.getvalue().encode('utf-8')

        return self.error("Invalid export filetype.")

    @cherrypy.expose
    def scaneventresultexportmulti(self: 'SpiderFootWebUi', ids: str, filetype: str = "csv", dialect: str = "excel") -> str:
        """Get scan event result data in CSV or Excel format for multiple scans

        Args:
            ids (str): comma separated list of scan IDs
            filetype (str): type of file ("xlsx|excel" or "csv")
            dialect (str): CSV dialect (default: excel)

        Returns:
            str: results in CSV or Excel format
        """
        dbh = SpiderFootDb(self.config)
        scaninfo = dict()
        data = list()
        scan_name = ""

        for id in ids.split(','):
            scaninfo[id] = dbh.scanInstanceGet(id)
            if scaninfo[id] is None:
                continue
            scan_name = scaninfo[id][0]
            data = data + dbh.scanResultEvent(id)

        if not data:
            return None

        if filetype.lower() in ["xlsx", "excel"]:
            rows = []
            for row in data:
                if row[4] == "ROOT":
                    continue
                lastseen = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[0]))
                datafield = str(row[1]).replace("<SFURL>", "").replace("</SFURL>", "")
                rows.append([scaninfo[row[12]][0], lastseen, str(row[4]), str(row[3]),
                            str(row[2]), row[13], datafield])

            if len(ids.split(',')) > 1 or scan_name == "":
                fname = "SpiderFoot.xlsx"
            else:
                fname = scan_name + "-SpiderFoot.xlsx"

            cherrypy.response.headers['Content-Disposition'] = content_disposition(fname)
            cherrypy.response.headers['Content-Type'] = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            cherrypy.response.headers['Pragma'] = "no-cache"
            return self.buildExcel(rows, ["Scan Name", "Updated", "Type", "Module",
                                   "Source", "F/P", "Data"], sheetNameIndex=2)

        if filetype.lower() == 'csv':
            fileobj = StringIO()
            parser = csv_export_writer(fileobj, dialect)
            parser.writerow(["Scan Name", "Updated", "Type", "Module", "Source", "F/P", "Data"])
            for row in data:
                if row[4] == "ROOT":
                    continue
                lastseen = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[0]))
                datafield = str(row[1]).replace("<SFURL>", "").replace("</SFURL>", "")
                parser.writerow([scaninfo[row[12]][0], lastseen, str(row[4]), str(row[3]),
                                str(row[2]), row[13], datafield])

            if len(ids.split(',')) > 1 or scan_name == "":
                fname = "SpiderFoot.csv"
            else:
                fname = scan_name + "-SpiderFoot.csv"

            cherrypy.response.headers['Content-Disposition'] = content_disposition(fname)
            cherrypy.response.headers['Content-Type'] = "application/csv"
            cherrypy.response.headers['Pragma'] = "no-cache"
            return fileobj.getvalue().encode('utf-8')

        return self.error("Invalid export filetype.")

    @cherrypy.expose
    def scansearchresultexport(self: 'SpiderFootWebUi', id: str, eventType: str = None, value: str = None, filetype: str = "csv", dialect: str = "excel") -> str:
        """Get search result data in CSV or Excel format

        Args:
            id (str): scan ID
            eventType (str): event type to search
            value (str): value to search for, as /search takes it
            filetype (str): type of file ("xlsx|excel" or "csv")
            dialect (str): CSV dialect (default: excel)

        Returns:
            str: results in CSV or Excel format
        """
        # the values as stored: /search's HTML escaping would reach the file as &quot; and &amp;
        data = self.searchBase(id, eventType, value, escape=False)

        if not data:
            return None

        if filetype.lower() in ["xlsx", "excel"]:
            rows = []
            for row in data:
                if row[10] == "ROOT":
                    continue
                datafield = str(row[1]).replace("<SFURL>", "").replace("</SFURL>", "")
                rows.append([row[0], str(row[10]), str(row[3]), str(row[2]), row[11], datafield])
            cherrypy.response.headers['Content-Disposition'] = "attachment; filename=SpiderFoot.xlsx"
            cherrypy.response.headers['Content-Type'] = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            cherrypy.response.headers['Pragma'] = "no-cache"
            return self.buildExcel(rows, ["Updated", "Type", "Module", "Source",
                                   "F/P", "Data"], sheetNameIndex=1)

        if filetype.lower() == 'csv':
            fileobj = StringIO()
            parser = csv_export_writer(fileobj, dialect)
            parser.writerow(["Updated", "Type", "Module", "Source", "F/P", "Data"])
            for row in data:
                if row[10] == "ROOT":
                    continue
                datafield = str(row[1]).replace("<SFURL>", "").replace("</SFURL>", "")
                parser.writerow([row[0], str(row[10]), str(row[3]), str(row[2]), row[11], datafield])
            cherrypy.response.headers['Content-Disposition'] = "attachment; filename=SpiderFoot.csv"
            cherrypy.response.headers['Content-Type'] = "application/csv"
            cherrypy.response.headers['Pragma'] = "no-cache"
            return fileobj.getvalue().encode('utf-8')

        return self.error("Invalid export filetype.")

    @cherrypy.expose
    def scanexportjsonmulti(self: 'SpiderFootWebUi', ids: str) -> str:
        """Get scan event result data in JSON format for multiple scans.

        Args:
            ids (str): comma separated list of scan IDs

        Returns:
            str: results in JSON format
        """
        dbh = SpiderFootDb(self.config)
        scaninfo = list()
        scan_name = ""

        for id in ids.split(','):
            scan = dbh.scanInstanceGet(id)

            if scan is None:
                continue

            scan_name = scan[0]

            for row in dbh.scanResultEvent(id):
                lastseen = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[0]))
                event_data = str(row[1]).replace("<SFURL>", "").replace("</SFURL>", "")
                source_data = str(row[2])
                source_module = str(row[3])
                event_type = row[4]
                false_positive = row[13]

                if event_type == "ROOT":
                    continue

                scaninfo.append({
                    "data": event_data,
                    "event_type": event_type,
                    "module": source_module,
                    "source_data": source_data,
                    "false_positive": false_positive,
                    "last_seen": lastseen,
                    "scan_name": scan_name,
                    "scan_target": scan[1]
                })

        if len(ids.split(',')) > 1 or scan_name == "":
            fname = "SpiderFoot.json"
        else:
            fname = scan_name + "-SpiderFoot.json"

        cherrypy.response.headers['Content-Disposition'] = content_disposition(fname)
        cherrypy.response.headers['Content-Type'] = "application/json; charset=utf-8"
        cherrypy.response.headers['Pragma'] = "no-cache"
        return json.dumps(scaninfo).encode('utf-8')

    @cherrypy.expose
    def scanviz(self: 'SpiderFootWebUi', id: str, gexf: str = "0") -> str:
        """Export entities from scan results for visualising.

        Args:
            id (str): scan ID
            gexf (str): TBD

        Returns:
            str: GEXF data
        """
        if not id:
            return None

        dbh = SpiderFootDb(self.config)
        data = dbh.scanResultEvent(id, filterFp=True)
        scan = dbh.scanInstanceGet(id)

        if not scan:
            return None

        scan_name = scan[0]

        root = scan[1]

        if gexf == "0":
            return SpiderFootHelpers.buildGraphJson([root], data)

        if not scan_name:
            fname = "SpiderFoot.gexf"
        else:
            fname = scan_name + "-SpiderFoot.gexf"

        cherrypy.response.headers['Content-Disposition'] = content_disposition(fname)
        cherrypy.response.headers['Content-Type'] = "application/gexf"
        cherrypy.response.headers['Pragma'] = "no-cache"
        return SpiderFootHelpers.buildGraphGexf([root], "SpiderFoot Export", data)

    @cherrypy.expose
    def scanvizmulti(self: 'SpiderFootWebUi', ids: str, gexf: str = "1") -> str:
        """Export entities results from multiple scans in GEXF format.

        Args:
            ids (str): scan IDs
            gexf (str): TBD

        Returns:
            str: GEXF data
        """
        dbh = SpiderFootDb(self.config)
        data = list()
        roots = list()
        scan_name = ""

        if not ids:
            return None

        for id in ids.split(','):
            scan = dbh.scanInstanceGet(id)
            if not scan:
                continue
            data = data + dbh.scanResultEvent(id, filterFp=True)
            roots.append(scan[1])
            scan_name = scan[0]

        if not data:
            return None

        if gexf == "0":
            # Not implemented yet
            return None

        if len(ids.split(',')) > 1 or scan_name == "":
            fname = "SpiderFoot.gexf"
        else:
            fname = scan_name + "-SpiderFoot.gexf"

        cherrypy.response.headers['Content-Disposition'] = content_disposition(fname)
        cherrypy.response.headers['Content-Type'] = "application/gexf"
        cherrypy.response.headers['Pragma'] = "no-cache"
        return SpiderFootHelpers.buildGraphGexf(roots, "SpiderFoot Export", data)

    # ---------------------------------------------------------- scan graph

    def scanGraph(self: 'SpiderFootWebUi', id: str) -> 'ScanGraph':
        """The scan's graph, built once and reused while the scan's results stay the same.

        Args:
            id (str): scan ID

        Returns:
            ScanGraph: the graph, or None when the scan does not exist
        """
        if not id or not isinstance(id, str):
            return None
        dbh = SpiderFootDb(self.config)
        scan = dbh.scanInstanceGet(id)
        if not scan:
            return None

        fingerprint = None
        try:
            with dbh.dbhLock:
                dbh.dbh.execute(
                    "SELECT COUNT(*), MAX(generated), SUM(false_positive) FROM tbl_scan_results WHERE scan_instance_id = ?",
                    [id])
                fingerprint = tuple(dbh.dbh.fetchone() or ()) + (scan[5],)
        except Exception:
            fingerprint = None

        if fingerprint is not None:
            with self._graphs_lock:
                cached = self._graphs.get(id)
                if cached and cached[0] == fingerprint:
                    self._graphs.move_to_end(id)
                    return cached[1]

        rows = dbh.scanResultEvent(id, 'ALL')
        names = dict()
        for name, info in (self.config.get('__modules__') or {}).items():
            if isinstance(info, dict) and info.get('name'):
                names[name] = info['name']
        graph = ScanGraph(id, scan, rows, names)

        if fingerprint is not None:
            with self._graphs_lock:
                self._graphs[id] = (fingerprint, graph)
                self._graphs.move_to_end(id)
                while len(self._graphs) > GRAPH_CACHE_SIZE:
                    self._graphs.popitem(last=False)
        return graph

    @staticmethod
    def _graph_int(value, default: int, low: int, high: int) -> int:
        try:
            number = int(str(value).strip())
        except (TypeError, ValueError):
            return default
        return max(low, min(high, number))

    @staticmethod
    def _graph_flag(value) -> bool:
        if isinstance(value, str):
            return value.strip().lower() not in ('', '0', 'false', 'no', 'off', 'none')
        return bool(value)

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @cherrypy.tools.gzip(mime_types=['application/json'])
    def scangraph(self: 'SpiderFootWebUi', id: str = None, maxnodes: str = "800", depth: str = "3", types: str = None, filterfp: str = "0") -> dict:
        """The scan as a graph of distinct (event type, value) nodes, for the graph tab and API clients.

        The root node (id "ROOT") is the scan target; events whose value is the
        target itself are folded into it. Edges run from the node of a source
        event to the node of an event found from it; relation is the display name
        of the module that found it. Big scans are pruned by distance from the
        root, then degree.

        Args:
            id (str): scan ID
            maxnodes (str): node limit, 1 to 10000 (default 800)
            depth (str): hops from the root, 1 to 50 (default 3)
            types (str): comma-separated event types to keep (the root always stays)
            filterfp (str): "1" leaves out false positives

        Returns:
            dict: {scan, root, depth, maxNodes, types, nodes: [{id, type, typeLabel, category,
            value (display label, cut to 160 characters), valueTruncated, length, module, modules,
            firstSeen, lastSeen, fp, risk, events, degree, depth, cluster, shared}],
            links: [{source, target, relation, module, derived, count}], clusters, truncated,
            totals: {nodes, links, events, withinDepth}}
        """
        if not id:
            return self.jsonify_error('400', "No scan specified.")
        try:
            graph = self.scanGraph(id)
        except Exception as e:
            self.log.error(f"Could not build the graph of scan {id}: {e}")
            return self.jsonify_error('500', "The scan's graph could not be built.")
        if graph is None:
            return self.jsonify_error('404', "Scan not found.")

        wanted = {t.strip() for t in str(types or '').split(',') if t.strip()} or None
        return graph.slice(
            depth=self._graph_int(depth, 3, 1, 50),
            max_nodes=self._graph_int(maxnodes, 800, 1, GRAPH_NODES_MAX),
            types=wanted,
            filter_fp=self._graph_flag(filterfp),
        )

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def scangraphnode(self: 'SpiderFootWebUi', id: str = None, node: str = None) -> dict:
        """One graph node in full: its whole value, modules, sources and neighbours.

        Args:
            id (str): scan ID
            node (str): node ID from scangraph ("ROOT" for the scan target)

        Returns:
            dict: the node as in scangraph, with value in full (up to 100,000 characters),
            label, modules: [{id, name, events}], confidence, visibility, hashes (event IDs),
            sources: [{id, type, typeLabel, value, relation, module}], neighbourTotal and
            neighbours: [{id, type, typeLabel, value, valueTruncated, direction ("in" or "out"),
            relation, module, derived, shared, fp, degree, root}]
        """
        if not id or not node:
            return self.jsonify_error('400', "Specify a scan and a node.")
        try:
            graph = self.scanGraph(id)
        except Exception as e:
            self.log.error(f"Could not build the graph of scan {id}: {e}")
            return self.jsonify_error('500', "The scan's graph could not be built.")
        if graph is None:
            return self.jsonify_error('404', "Scan not found.")
        if node not in graph.nodes:
            return self.jsonify_error('404', "Node not found in this scan.")
        return graph.detail(node)

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @cherrypy.tools.gzip(mime_types=['application/json'])
    def scangraphexpand(self: 'SpiderFootWebUi', id: str = None, node: str = None, limit: str = "200") -> dict:
        """A node's neighbourhood as graph nodes and links, to add to a loaded graph.

        Args:
            id (str): scan ID
            node (str): node ID
            limit (str): most neighbours to return, 1 to 2000 (default 200), best connected first

        Returns:
            dict: {scan, node, nodes (the node first), links, clusters, total, truncated}
        """
        if not id or not node:
            return self.jsonify_error('400', "Specify a scan and a node.")
        try:
            graph = self.scanGraph(id)
        except Exception as e:
            self.log.error(f"Could not build the graph of scan {id}: {e}")
            return self.jsonify_error('500', "The scan's graph could not be built.")
        if graph is None:
            return self.jsonify_error('404', "Scan not found.")
        if node not in graph.nodes:
            return self.jsonify_error('404', "Node not found in this scan.")
        return graph.expand(node, self._graph_int(limit, 200, 1, 2000))

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def scanopts(self: 'SpiderFootWebUi', id: str) -> dict:
        """Return configuration used for the specified scan as JSON.

        Args:
            id: scan ID

        Returns:
            dict: scan options for the specified scan
        """
        dbh = SpiderFootDb(self.config)
        ret = dict()

        meta = dbh.scanInstanceGet(id)
        if not meta:
            return ret

        if meta[3] != 0:
            started = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(meta[3]))
        else:
            started = "Not yet"

        if meta[4] != 0:
            finished = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(meta[4]))
        else:
            finished = "Not yet"

        ret['meta'] = [meta[0], meta[1], meta[2], started, finished, meta[5]]
        # Secrets are masked as on the settings page; reruns and clones read
        # the stored values themselves, never this answer.
        ret['config'], ret['masked'] = self.maskedScanConfig(dbh.scanConfigGet(id))
        ret['configdesc'] = dict()
        for key in list(ret['config'].keys()):
            if ':' not in key:
                globaloptdescs = self.config.get('__globaloptdescs__')
                if globaloptdescs:
                    ret['configdesc'][key] = globaloptdescs.get(key, f"{key} (legacy)")
            else:
                [modName, modOpt] = key.split(':')
                if modName not in list(self.config['__modules__'].keys()):
                    continue

                if modOpt not in list(self.config['__modules__'][modName]['optdescs'].keys()):
                    continue

                ret['configdesc'][key] = self.config['__modules__'][modName]['optdescs'][modOpt]

        return ret

    def maskedScanConfig(self: 'SpiderFootWebUi', config: dict) -> tuple:
        """A scan's stored configuration with its secrets masked, as the settings page shows them.

        Args:
            config (dict): scanConfigGet() of a scan: "_global" and "sfp_module:option" keys

        Returns:
            tuple: (config to show, {key: "set", "unset" or "url"} for each masked option)
        """
        modules = self.config.get('__modules__') or {}
        shown, masked = dict(), dict()
        for key, value in (config or {}).items():
            if ':' in key:
                module, name = key.split(':', 1)
                current = ((modules.get(module) or {}).get('opts') or {}).get(name)
            else:
                name = key
                current = self.config.get(key, self.defaultConfig.get(key))
            shown[key], state = masked_option(name, value, current)
            if state:
                masked[key] = state
        return shown, masked

    @cherrypy.expose
    @same_origin_only
    def rerunscan(self: 'SpiderFootWebUi', id: str) -> None:
        """Rerun a scan.

        Args:
            id (str): scan ID

        Returns:
            None

        Raises:
            HTTPRedirect: redirect to info page for new scan
        """
        # Snapshot the current configuration to be used by the scan
        cfg = self.scanConfig()
        modlist = list()
        dbh = SpiderFootDb(cfg)
        info = dbh.scanInstanceGet(id)

        if not info:
            return self.error("Invalid scan ID.")

        # older versions stored names HTML-escaped; the new scan gets the name as typed
        scanname = unescape_html(info[0])

        scanconfig = dbh.scanConfigGet(id)
        if not scanconfig:
            return self.error(f"Error loading config from scan: {id}")

        modlist = scanconfig['_modulesenabled'].split(',')
        if "sfp__stor_stdout" in modlist:
            modlist.remove("sfp__stor_stdout")

        # the type the scan seeded its target as; guessed for older scans
        scantarget, targetType, problem = parse_stored_target(info[1], dbh.scanSeedType(id))
        if problem:
            return self.error(f"Cannot rerun scan {id}: {problem}")

        # Start running a new scan
        scanId, problem = self.startScanProcess(dbh, scanname, scantarget, targetType, modlist, cfg)
        if problem:
            return self.error(problem)

        raise cherrypy.HTTPRedirect(f"{self.docroot}/scaninfo?id={scanId}", status=302)

    @cherrypy.expose
    @same_origin_only
    def rerunscanmulti(self: 'SpiderFootWebUi', ids: str) -> str:
        """Rerun scans.

        Args:
            ids (str): comma separated list of scan IDs

        Returns:
            str: error page HTML, when a scan cannot be rerun

        Raises:
            HTTPRedirect: 303 to the scan list once every scan has started again
        """
        # Snapshot the current configuration to be used by the scan
        cfg = self.scanConfig()
        modlist = list()
        dbh = SpiderFootDb(cfg)

        for id in ids.split(","):
            info = dbh.scanInstanceGet(id)
            if not info:
                return self.error("Invalid scan ID.")

            scanconfig = dbh.scanConfigGet(id)
            scanname = unescape_html(info[0])

            if not scanconfig:
                return self.error("Something went wrong internally.")

            modlist = scanconfig['_modulesenabled'].split(',')
            if "sfp__stor_stdout" in modlist:
                modlist.remove("sfp__stor_stdout")

            # names are stored without their quotes: this used to refuse them;
            # the type is the one the scan seeded its target as (guessed for older scans)
            scantarget, targetType, problem = parse_stored_target(info[1], dbh.scanSeedType(id))
            if problem:
                return self.error(f"Cannot rerun scan {id}: {problem}")

            # Start running a new scan
            scanId, problem = self.startScanProcess(dbh, scanname, scantarget, targetType, modlist, cfg)
            if problem:
                return self.error(problem)

        # Redirect (303, so the browser follows with a GET) instead of rendering
        # the list at this address: a reload or a restored tab would start the
        # scans all over again.
        raise cherrypy.HTTPRedirect(f"{self.docroot}/?rerunscans=1", status=303)

    @cherrypy.expose
    def newscan(self: 'SpiderFootWebUi') -> str:
        """Configure a new scan.

        Returns:
            str: New scan page HTML
        """
        dbh = SpiderFootDb(self.config)
        types = dbh.eventTypes()
        return self.render('newscan.tmpl', pageid='NEWSCAN', types=types, sc=sentence_case,
                           modules=self.config['__modules__'], scanname="",
                           selectedmods="", scantarget="", title='New scan')

    @cherrypy.expose
    def clonescan(self: 'SpiderFootWebUi', id: str) -> str:
        """Clone an existing scan (pre-selected options in the newscan page).

        Args:
            id (str): scan ID to clone

        Returns:
            str: New scan page HTML pre-populated with options from cloned scan.
        """
        dbh = SpiderFootDb(self.config)
        types = dbh.eventTypes()
        info = dbh.scanInstanceGet(id)

        if not info:
            return self.error("Invalid scan ID.")

        scanconfig = dbh.scanConfigGet(id)
        scanname = info[0]
        scantarget = info[1]

        if scanname == "" or scantarget == "" or len(scanconfig) == 0:
            return self.error("Something went wrong internally.")

        # Names go back in quotes (the template escapes them): by the type the
        # scan seeded its target as, so a user name "12345" is not shown as an
        # AS number; for older scans that stored no seed, by guessing.
        seedType = dbh.scanSeedType(id)
        if seedType in ("HUMAN_NAME", "USERNAME") or (seedType is None and SpiderFootHelpers.targetTypeFromString(scantarget) is None):
            scantarget = '"' + scantarget + '"'

        modlist = scanconfig['_modulesenabled'].split(',')

        return self.render('newscan.tmpl', pageid='NEWSCAN', types=types, sc=sentence_case,
                           modules=self.config['__modules__'], selectedmods=modlist,
                           scanname=unescape_html(scanname),
                           scantarget=unescape_html(scantarget), title='New scan')

    @cherrypy.expose
    def index(self: 'SpiderFootWebUi', rerunscans: str = None) -> str:
        """Show scan list page.

        Args:
            rerunscans (str): set by rerunscanmulti's redirect, to say the scans started again

        Returns:
            str: Scan list page HTML
        """
        return self.render('scanlist.tmpl', rerunscans=bool(rerunscans), pageid='SCANLIST', title='Scans')

    @cherrypy.expose
    def scaninfo(self: 'SpiderFootWebUi', id: str) -> str:
        """Information about a selected scan.

        Args:
            id (str): scan id

        Returns:
            str: scan info page HTML
        """
        dbh = SpiderFootDb(self.config)
        res = dbh.scanInstanceGet(id)
        if res is None:
            return self.error("Scan ID not found.")

        name = unescape_html(res[0])
        return self.render('scaninfo.tmpl', id=id, name=name, target=unescape_html(res[1]), status=res[5],
                           pageid="SCANLIST", title=name or 'Scan')

    @cherrypy.expose
    def opts(self: 'SpiderFootWebUi', updated: str = None) -> str:
        """Show module and global settings page.

        Args:
            updated (str): scan options were updated successfully

        Returns:
            str: scan options page HTML
        """
        # Secret options (is_secret_option), and URL options whose value carries
        # user:password@, are rendered as password fields that say whether a
        # value is set, never the value; the page leaves an untouched one out
        # of what it saves, which keeps the stored value.
        return self.render('opts.tmpl', opts=self.config, pageid='SETTINGS', token=self.token,
                           updated=updated, title='Settings', is_secret=is_secret_setting,
                           url_shown=url_credentials_shown)

    @cherrypy.expose
    def optsexport(self: 'SpiderFootWebUi', pattern: str = None) -> str:
        """Export configuration.

        Args:
            pattern (str): TBD

        Returns:
            str: Configuration settings
        """
        sf = SpiderFoot(self.config)
        conf = sf.configSerialize(self.config)
        content = ""

        for opt in sorted(conf):
            if ":_" in opt or opt.startswith("_"):
                continue

            if pattern:
                if pattern in opt:
                    content += f"{opt}={conf[opt]}\n"
            else:
                content += f"{opt}={conf[opt]}\n"

        cherrypy.response.headers['Content-Disposition'] = 'attachment; filename="SpiderFoot.cfg"'
        cherrypy.response.headers['Content-Type'] = "text/plain"
        return content

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def optsraw(self: 'SpiderFootWebUi') -> str:
        """Return global and module settings as json.

        Returns:
            str: settings as JSON
        """
        ret = dict()
        for opt in self.config:
            if not opt.startswith('__'):
                ret["global." + opt] = self.config[opt]
                continue

            if opt == '__modules__':
                for mod in sorted(self.config['__modules__'].keys()):
                    for mo in sorted(self.config['__modules__'][mod]['opts'].keys()):
                        if mo.startswith("_"):
                            continue
                        ret["module." + mod + "." + mo] = self.config['__modules__'][mod]['opts'][mo]

        return ['SUCCESS', {'token': self.token, 'data': ret}]

    def sweepOrphans(self: 'SpiderFootWebUi', dbh: SpiderFootDb = None) -> bool:
        """End the active scans whose scanner process is proven dead, at most once per ORPHAN_SWEEP_INTERVAL.

        Called at start-up and by the reads that show scan states (/scanlist,
        /scanstatus, and /query, which the MCP web backend reads through), so
        a scanner that dies while this server keeps running no longer leaves
        its scan "running" (or a dead ABORT-REQUESTED scan without a Stop or
        Delete button) until the next stop, delete or restart. Between sweeps
        a call costs one clock read. A failing sweep is logged, never raised.

        Args:
            dbh (SpiderFootDb): database handle (default: a new one)

        Returns:
            bool: a sweep ran
        """
        throttle = getattr(self, '_orphanSweep', None)
        if throttle is not None and not throttle.claim():
            return False
        try:
            sweepOrphanedScans(dbh or SpiderFootDb(self.config), log=self.log)
        except Exception as e:  # noqa: BLE001 - neither start-up nor a read may fail over it
            self.log.error(f"Could not check for scans whose scanner died: {e}")
        return True

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @same_origin_only
    def scandelete(self: 'SpiderFootWebUi', id: str, force: str = None) -> str:
        """Delete scan(s).

        A scan that has not ended is refused, unless its scanner process is
        proven dead (the scan is then ended first). With force, a scan whose
        scanner's liveness is unknown (started by an older SpiderFoot, which
        left no lock file, or on another machine) is deleted too, after the
        operator confirmed it; a scan whose scanner is alive never is. Each
        forced deletion is logged.

        Args:
            id (str): comma separated list of scan IDs
            force (str): "1" to delete scans whose scanner's liveness is unknown

        Returns:
            str: "" on success, else {"error": {"http_status", "message"}}
        """
        if not id:
            return self.jsonify_error('404', "No scan specified")

        dbh = SpiderFootDb(self.config)
        # each scan once: one check, one deletion and one log line per scan
        ids = list(dict.fromkeys(id.split(',')))
        forcing = _truthy(force)
        forced = []

        for scan_id in ids:
            res = dbh.scanInstanceGet(scan_id)
            if not res:
                return self.jsonify_error('404', f"Scan {scan_id} does not exist")

            liveness = None
            if res[5] in SCAN_ACTIVE:
                # A scan whose scanner died (a restart, kill -9) ends now and can go.
                sweepOrphanedScans(dbh, [scan_id], log=self.log)
                res = dbh.scanInstanceGet(scan_id)
                if res and res[5] in SCAN_ACTIVE:
                    liveness, _ = SpiderFootScannerLock.probe(dbh.path, scan_id)
            refusal = self.deleteRefusal(scan_id, res[5] if res else None, liveness, forcing)
            if refusal:
                return self.jsonify_error('400', refusal)
            if res and res[5] in SCAN_ACTIVE:
                forced.append((scan_id, res[5]))

        for scan_id in ids:
            dbh.scanInstanceDelete(scan_id)
        for scan_id, status in forced:
            self.log.warning(f"Scan [{scan_id}] was {status} and SpiderFoot could not tell whether its scanner "
                             "was still running: deleted, forced by the operator.")

        return ""

    @staticmethod
    def deleteRefusal(scan_id: str, scan_status: str, liveness: str = None, force: bool = False) -> str:
        """Why a scan in this state cannot be deleted, or '' when it can be.

        Args:
            scan_id (str): scan instance ID
            scan_status (str): its status
            liveness (str): for a scan that has not ended, its scanner's
                (SpiderFootScannerLock.ALIVE or UNKNOWN), or None when not known
            force (bool): the operator confirmed deleting a scan whose scanner's liveness is unknown

        Returns:
            str: message for the error response
        """
        if scan_status not in SCAN_ACTIVE:
            return ''
        if liveness == SpiderFootScannerLock.UNKNOWN and force:
            return ''
        if liveness == SpiderFootScannerLock.ALIVE and force:
            return (f"Scan {scan_id} is {scan_status} and its scanner process is running, so it cannot be "
                    "deleted, not even with force: stop it first.")
        if scan_status in SCAN_STOPPING:
            refusal = f"Scan {scan_id} is stopping. You can delete it once it has stopped."
        else:
            refusal = f"Scan {scan_id} is {scan_status}. You cannot delete a scan that has not ended: stop it first."
        if liveness == SpiderFootScannerLock.UNKNOWN:
            refusal += (" SpiderFoot cannot tell whether its scanner is still running (an older SpiderFoot, or "
                        "another machine, started it). If you are sure it is not, delete it with force.")
        return refusal

    @cherrypy.expose
    @same_origin_only
    def savesettings(self: 'SpiderFootWebUi', allopts: str, token: str, configFile: 'cherrypy._cpreqbody.Part' = None) -> None:
        """Save settings, also used to completely reset them to default.

        Args:
            allopts: TBD
            token (str): CSRF token
            configFile (cherrypy._cpreqbody.Part): TBD

        Returns:
            None

        Raises:
            HTTPRedirect: redirect to scan settings
        """
        refusal = self.tokenRefusal(token)
        if refusal:
            return self.error(refusal)

        # configFile seems to get set even if a file isn't uploaded
        if configFile and configFile.file:
            try:
                contents = configFile.file.read()

                if isinstance(contents, bytes):
                    contents = contents.decode('utf-8')

                tmp = dict()
                for line in contents.split("\n"):
                    if "=" not in line:
                        continue

                    opt_array = line.strip().split("=")
                    if len(opt_array) == 1:
                        opt_array[1] = ""

                    tmp[opt_array[0]] = '='.join(opt_array[1:])

                allopts = json.dumps(tmp).encode('utf-8')
            except Exception as e:
                return self.error(f"Failed to parse input file. Was it generated from SpiderFoot? ({e})")

        # Reset config to default
        if allopts == "RESET":
            if self.reset_settings():
                raise cherrypy.HTTPRedirect(f"{self.docroot}/opts?updated=1")
            return self.error("Failed to reset settings")

        # Save settings
        try:
            dbh = SpiderFootDb(self.config)
            cleanopts = option_values(json.loads(allopts))

            currentopts = deepcopy(self.config)

            # Make a new config where the user options override
            # the current system config.
            sf = SpiderFoot(self.config)
            self.config = sf.configUnserialize(cleanopts, currentopts)
            dbh.configSet(sf.configSerialize(self.config))
        except Exception as e:
            return self.error(f"Processing one or more of your inputs failed: {e}")

        raise cherrypy.HTTPRedirect(f"{self.docroot}/opts?updated=1")

    @cherrypy.expose
    @same_origin_only
    def savesettingsraw(self: 'SpiderFootWebUi', allopts: str, token: str) -> str:
        """Save settings, also used to completely reset them to default.

        Args:
            allopts: TBD
            token (str): CSRF token

        Returns:
            str: save success as JSON
        """
        cherrypy.response.headers['Content-Type'] = "application/json; charset=utf-8"

        refusal = self.tokenRefusal(token)
        if refusal:
            return json.dumps(["ERROR", refusal]).encode('utf-8')

        # Reset config to default
        if allopts == "RESET":
            if self.reset_settings():
                return json.dumps(["SUCCESS", ""]).encode('utf-8')
            return json.dumps(["ERROR", "Failed to reset settings"]).encode('utf-8')

        # Save settings
        try:
            dbh = SpiderFootDb(self.config)
            cleanopts = option_values(json.loads(allopts))

            currentopts = deepcopy(self.config)

            # Make a new config where the user options override
            # the current system config.
            sf = SpiderFoot(self.config)
            self.config = sf.configUnserialize(cleanopts, currentopts)
            dbh.configSet(sf.configSerialize(self.config))
        except Exception as e:
            return json.dumps(["ERROR", f"Processing one or more of your inputs failed: {e}"]).encode('utf-8')

        return json.dumps(["SUCCESS", ""]).encode('utf-8')

    def reset_settings(self: 'SpiderFootWebUi') -> bool:
        """Reset settings to default.

        Returns:
            bool: success
        """
        try:
            dbh = SpiderFootDb(self.config)
            dbh.configClear()  # Clear it in the DB
            self.config = deepcopy(self.defaultConfig)  # Clear in memory
        except Exception:
            return False

        return True

    @cherrypy.expose
    @same_origin_only
    def resultsetfp(self: 'SpiderFootWebUi', id: str, resultids: str, fp: str) -> str:
        """Set a bunch of results (hashes) as false positive.

        Args:
            id (str): scan ID
            resultids (str): comma separated list of result IDs
            fp (str): 0 or 1

        Returns:
            str: set false positive status as JSON
        """
        cherrypy.response.headers['Content-Type'] = "application/json; charset=utf-8"

        dbh = SpiderFootDb(self.config)

        if fp not in ["0", "1"]:
            return json.dumps(["ERROR", "No FP flag set or not set correctly."]).encode('utf-8')

        try:
            ids = json.loads(resultids)
        except Exception:
            return json.dumps(["ERROR", "No IDs supplied."]).encode('utf-8')

        # Cannot set FPs if a scan is not completed
        status = dbh.scanInstanceGet(id)
        if not status:
            return self.error(f"Invalid scan ID: {id}")

        if status[5] not in ["ABORTED", "FINISHED", "ERROR-FAILED"]:
            return json.dumps([
                "WARNING",
                "Scan must be in a finished state when setting False Positives."
            ]).encode('utf-8')

        # Make sure the user doesn't set something as non-FP when the
        # parent is set as an FP.
        if fp == "0":
            data = dbh.scanElementSourcesDirect(id, ids)
            for row in data:
                if str(row[14]) == "1":
                    return json.dumps([
                        "WARNING",
                        f"Cannot unset element {row[8]} as False Positive if a parent element is still False Positive."
                    ]).encode('utf-8')

        # Set all the children as FPs too.. it's only logical afterall, right?
        childs = dbh.scanElementChildrenAll(id, ids)
        allIds = ids + childs

        ret = dbh.scanResultsUpdateFP(id, allIds, fp)
        if ret:
            return json.dumps(["SUCCESS", ""]).encode('utf-8')

        return json.dumps(["ERROR", "Exception encountered."]).encode('utf-8')

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def eventtypes(self: 'SpiderFootWebUi') -> list:
        """List all event types.

        Returns:
            list: list of event types
        """
        cherrypy.response.headers['Content-Type'] = "application/json; charset=utf-8"

        dbh = SpiderFootDb(self.config)
        types = dbh.eventTypes()
        ret = list()

        for r in types:
            ret.append([r[1], r[0]])

        return sorted(ret, key=itemgetter(0))

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def modules(self: 'SpiderFootWebUi') -> list:
        """List all modules.

        Returns:
            list: list of modules
        """
        cherrypy.response.headers['Content-Type'] = "application/json; charset=utf-8"

        ret = list()

        modinfo = list(self.config['__modules__'].keys())
        if not modinfo:
            return ret

        modinfo.sort()

        for m in modinfo:
            if "__" in m:
                continue
            ret.append({'name': m, 'descr': self.config['__modules__'][m]['descr']})

        return ret

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def correlationrules(self: 'SpiderFootWebUi') -> list:
        """List all correlation rules.

        Returns:
            list: list of correlation rules
        """
        cherrypy.response.headers['Content-Type'] = "application/json; charset=utf-8"

        ret = list()

        rules = self.config['__correlationrules__']
        if not rules:
            return ret

        for r in rules:
            ret.append({
                'id': r['id'],
                'name': r['meta']['name'],
                'descr': r['meta']['description'],
                'risk': r['meta']['risk'],
            })

        return ret

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def ping(self: 'SpiderFootWebUi') -> list:
        """For the CLI to test connectivity to this server.

        Returns:
            list: SpiderFoot version as JSON
        """
        return ["SUCCESS", __version__]

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def targettype(self: 'SpiderFootWebUi', target: str = None) -> dict:
        """Detect the type SpiderFoot gives a scan target, as startscan would.

        Args:
            target (str): scan target as typed

        Returns:
            dict: {"target": str, "type": event type or None, "descr": its description or None,
            "scantarget": the target startscan would scan, as stored, or None}; type and scantarget
            are None for a target startscan would refuse. Clients (sfmcp) read scantarget to know
            that this server scans targets as typed: older ones HTML-escaped them.
        """
        # not a str when the query string has the field twice
        value = target.strip() if isinstance(target, str) else ''
        ret = {'target': value, 'type': None, 'descr': None, 'scantarget': None}
        if not value:
            return ret

        scantarget, targetType, problem = parse_scan_target(value)
        if problem:
            return ret

        ret['type'] = targetType
        ret['scantarget'] = scantarget
        try:
            dbh = SpiderFootDb(self.config)
            for row in dbh.eventTypes():
                if row[1] == targetType:
                    ret['descr'] = row[0]
                    break
        except Exception as e:
            # the description is a nicety; the type is the answer
            self.log.debug(f"targettype: could not read event type descriptions: {e}")

        return ret

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def query(self: 'SpiderFootWebUi', query: str) -> str:
        """For the CLI to run queries against the database.

        Args:
            query (str): SQL query

        Returns:
            str: query results as JSON
        """
        dbh = SpiderFootDb(self.config)

        if not query:
            return self.jsonify_error('400', "Invalid query.")

        if not query.lower().startswith("select"):
            return self.jsonify_error('400', "Non-SELECTs are unpredictable and not recommended.")

        # sfcli and the MCP web backend read scan states through here
        self.sweepOrphans(dbh)

        try:
            ret = dbh.dbh.execute(query)
            data = ret.fetchall()
            columnNames = [c[0] for c in dbh.dbh.description]
            return [dict(zip(columnNames, row)) for row in data]
        except Exception as e:
            return self.jsonify_error('500', str(e))

    @cherrypy.expose
    @same_origin_only
    def startscan(self: 'SpiderFootWebUi', scanname: str, scantarget: str, modulelist: str, typelist: str, usecase: str) -> str:
        """Initiate a scan.

        Args:
            scanname (str): scan name
            scantarget (str): scan target
            modulelist (str): comma separated list of modules to use
            typelist (str): selected modules based on produced event data types
            usecase (str): selected module group (passive, investigate, footprint, all)

        Returns:
            str: start scan status as JSON

        Raises:
            HTTPRedirect: redirect to new scan info page
        """
        wants_json = 'application/json' in (cherrypy.request.headers.get('Accept') or '')

        def refuse(json_message: str, html_message: str = None):
            if wants_json:
                cherrypy.response.headers['Content-Type'] = "application/json; charset=utf-8"
                return json.dumps(["ERROR", json_message]).encode('utf-8')
            return self.error(html_message or json_message)

        # The name and target are validated, then stored and scanned as typed.
        # They used to be HTML-escaped here, so "Conan O'Brien" was scanned as
        # "Conan O&#x27;Brien"; pages and exports escape them when they show them.
        scanname, problem = check_scan_name(scanname)
        if problem:
            return refuse(f"Incorrect usage: {problem}", f"Invalid request: {problem}")

        if not normalise_target(scantarget):
            return refuse("Incorrect usage: scan target was not specified.", "Invalid request: scan target was not specified.")

        if not typelist and not modulelist and not usecase:
            return refuse("Incorrect usage: no modules specified for scan.", "Invalid request: no modules specified for scan.")

        scantarget, targetType, problem = parse_scan_target(scantarget)
        if problem == "Unrecognised target type.":
            return refuse(problem, "Invalid target type. Could not recognize it as a target SpiderFoot supports.")
        if problem:
            return refuse(problem[0].upper() + problem[1:])

        # Swap the globalscantable for the database handler
        dbh = SpiderFootDb(self.config)

        # Snapshot the current configuration to be used by the scan
        cfg = self.scanConfig()
        sf = SpiderFoot(cfg)

        modlist = list()

        # User selected modules
        if modulelist:
            modlist = modulelist.replace('module_', '').split(',')

        # User selected types
        if len(modlist) == 0 and typelist:
            typesx = typelist.replace('type_', '').split(',')

            # 1. Find all modules that produce the requested types
            modlist = sf.modulesProducing(typesx)
            newmods = deepcopy(modlist)
            newmodcpy = deepcopy(newmods)

            # 2. For each type those modules consume, get modules producing
            while len(newmodcpy) > 0:
                for etype in sf.eventsToModules(newmodcpy):
                    xmods = sf.modulesProducing([etype])
                    for mod in xmods:
                        if mod not in modlist:
                            modlist.append(mod)
                            newmods.append(mod)
                newmodcpy = deepcopy(newmods)
                newmods = list()

        # User selected a use case: any case, as sfcli documents "passive" and
        # the new-scan page sends "Passive"
        if len(modlist) == 0 and usecase:
            wanted = usecase.strip().lower()
            for mod in self.config['__modules__']:
                groups = [str(g).lower() for g in self.config['__modules__'][mod].get('group') or []]
                if wanted == 'all' or wanted in groups:
                    modlist.append(mod)

        # If we somehow got all the way through to here and still don't have any modules selected
        if not modlist:
            return refuse("Incorrect usage: no modules specified for scan.", "Invalid request: no modules specified for scan.")

        # Add our mandatory storage module
        if "sfp__stor_db" not in modlist:
            modlist.append("sfp__stor_db")
        modlist.sort()

        # Delete the stdout module in case it crept in
        if "sfp__stor_stdout" in modlist:
            modlist.remove("sfp__stor_stdout")

        # Start running a new scan, and wait until it has initialized
        scanId, problem = self.startScanProcess(dbh, scanname, scantarget, targetType, modlist, cfg)
        if problem:
            return refuse(problem.replace("[-] ", "", 1), problem)

        if wants_json:
            cherrypy.response.headers['Content-Type'] = "application/json; charset=utf-8"
            return json.dumps(["SUCCESS", scanId]).encode('utf-8')

        raise cherrypy.HTTPRedirect(f"{self.docroot}/scaninfo?id={scanId}")

    @staticmethod
    def stopRefusal(scan_id: str, scan_status: str) -> str:
        """Why a scan in this state cannot be stopped, or '' when it can be (or is stopping already).

        Args:
            scan_id (str): scan instance ID
            scan_status (str): its status

        Returns:
            str: message for the error response
        """
        if scan_status in SCAN_STOPPABLE or scan_status in SCAN_STOPPING:
            return ''
        if scan_status == "FINISHED":
            return f"Scan {scan_id} has already finished."
        if scan_status == "ABORTED":
            return f"Scan {scan_id} has already aborted."
        if scan_status == "ERROR-FAILED":
            return f"Scan {scan_id} has failed, so it is not running."
        return f"Scan {scan_id} is {scan_status}, so it cannot be stopped."

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @same_origin_only
    def stopscan(self: 'SpiderFootWebUi', id: str) -> str:
        """Stop a scan.

        A scan can be stopped from the moment it exists until it ends: the
        scanner re-reads its status while it starts up and never starts its
        modules once a stop is pending. Stopping a scan that is already
        stopping (ABORT-REQUESTED, ABORTING) succeeds and changes nothing.
        A scan whose scanner process is proven dead (a restart, kill -9)
        could never honour the request, so it is marked ABORTED at once.

        Args:
            id (str): comma separated list of scan IDs

        Returns:
            str: "" on success, else {"error": {"http_status", "message"}}
        """
        if not id:
            return self.jsonify_error('404', "No scan specified")

        dbh = SpiderFootDb(self.config)
        ids = id.split(',')

        for scan_id in ids:
            res = dbh.scanInstanceGet(scan_id)
            if not res:
                return self.jsonify_error('404', f"Scan {scan_id} does not exist")

            refusal = self.stopRefusal(scan_id, res[5])
            if refusal:
                return self.jsonify_error('400', refusal)

        for scan_id in ids:
            # Only while it can still be stopped: a scan that finished since the
            # check above must not be left "stopping" for good.
            requestScanStop(dbh, scan_id)
            if sweepOrphanedScans(dbh, [scan_id], log=self.log):
                continue  # its scanner was gone: the scan is ABORTED now
            res = dbh.scanInstanceGet(scan_id)
            refusal = self.stopRefusal(scan_id, res[5]) if res else f"Scan {scan_id} does not exist"
            if refusal:
                return self.jsonify_error('400', refusal)

        return ""

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @same_origin_only
    def vacuum(self) -> list:
        """Vacuum the database.

        Returns:
            list: ["SUCCESS", ""] or ["ERROR", message]; json_out encodes it (it used to
            get bytes, which it cannot encode, so every call answered 500)
        """
        dbh = SpiderFootDb(self.config)
        try:
            if dbh.vacuumDB():
                return ["SUCCESS", ""]
            return ["ERROR", "Vacuuming the database failed"]
        except Exception as e:
            return ["ERROR", f"Vacuuming the database failed: {e}"]

    #
    # DATA PROVIDERS
    #

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def scanlog(self: 'SpiderFootWebUi', id: str, limit: str = None, rowId: str = None, reverse: str = None) -> list:
        """Scan log data.

        Args:
            id (str): scan ID
            limit (str): TBD
            rowId (str): TBD
            reverse (str): TBD

        Returns:
            list: scan log
        """
        dbh = SpiderFootDb(self.config)
        retdata = []

        try:
            data = dbh.scanLogs(id, limit, rowId, reverse)
        except Exception:
            return retdata

        for row in data:
            generated = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[0] / 1000))
            retdata.append([generated, row[1], row[2], html.escape(row[3]), row[4]])

        return retdata

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def scanerrors(self: 'SpiderFootWebUi', id: str, limit: str = None) -> list:
        """Scan error data.

        Args:
            id (str): scan ID
            limit (str): limit number of results

        Returns:
            list: scan errors
        """
        dbh = SpiderFootDb(self.config)
        retdata = []

        # the limit arrives as text from the query string; scanErrors takes an
        # int and raised on anything else, so the answer was always empty
        limit = str(limit or '').strip()
        limit = int(limit) if limit.isdigit() else 0

        try:
            data = dbh.scanErrors(id, limit)
        except Exception:
            return retdata

        for row in data:
            generated = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[0] / 1000))
            retdata.append([generated, row[1], html.escape(str(row[2]))])

        return retdata

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def scanlist(self: 'SpiderFootWebUi') -> list:
        """Produce a list of scans.

        Scans whose scanner died while this server kept running are ended
        first (at most every ORPHAN_SWEEP_INTERVAL seconds).

        Returns:
            list: one row per scan: ID, name, target, created, started,
            finished, status, element count, correlations by risk, and, for a
            scan that has not ended, its scanner's liveness ("alive", "dead" or
            "unknown"; None for a scan that has ended)
        """
        dbh = SpiderFootDb(self.config)
        self.sweepOrphans(dbh)
        data = dbh.scanInstanceList()
        retdata = []

        for row in data:
            created = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[3]))
            riskmatrix = {
                "HIGH": 0,
                "MEDIUM": 0,
                "LOW": 0,
                "INFO": 0
            }
            correlations = dbh.scanCorrelationSummary(row[0], by="risk")
            if correlations:
                for c in correlations:
                    riskmatrix[c[0]] = c[1]

            if row[4] == 0:
                started = "Not yet"
            else:
                started = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[4]))

            if row[5] == 0:
                finished = "Not yet"
            else:
                finished = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[5]))

            # whether the UI may offer a forced delete (unknown) or a plain one (dead)
            liveness = SpiderFootScannerLock.probe(dbh.path, row[0])[0] if row[6] in SCAN_ACTIVE else None

            retdata.append([row[0], row[1], row[2], created, started, finished, row[6], row[7], riskmatrix, liveness])

        return retdata

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def scanstatus(self: 'SpiderFootWebUi', id: str) -> list:
        """Show basic information about a scan, including status and number of each event type.

        Args:
            id (str): scan ID

        Returns:
            list: scan status
        """
        dbh = SpiderFootDb(self.config)
        self.sweepOrphans(dbh)
        data = dbh.scanInstanceGet(id)

        if not data:
            return []

        created = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(data[2]))
        started = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(data[3]))
        ended = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(data[4]))
        riskmatrix = {
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0
        }
        correlations = dbh.scanCorrelationSummary(id, by="risk")
        if correlations:
            for c in correlations:
                riskmatrix[c[0]] = c[1]

        return [data[0], data[1], created, started, ended, data[5], riskmatrix]

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def scansummary(self: 'SpiderFootWebUi', id: str, by: str) -> list:
        """Summary of scan results.

        Args:
            id (str): scan ID
            by (str): filter by type

        Returns:
            list: scan summary
        """
        retdata = []

        dbh = SpiderFootDb(self.config)

        try:
            scandata = dbh.scanResultSummary(id, by)
        except Exception:
            return retdata

        try:
            statusdata = dbh.scanInstanceGet(id)
        except Exception:
            return retdata

        for row in scandata:
            if row[0] == "ROOT":
                continue
            lastseen = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[2]))
            retdata.append([row[0], row[1], lastseen, row[3], row[4], statusdata[5]])

        return retdata

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def scancorrelations(self: 'SpiderFootWebUi', id: str) -> list:
        """Correlation results from a scan.

        Args:
            id (str): scan ID

        Returns:
            list: correlation result list
        """
        retdata = []

        dbh = SpiderFootDb(self.config)

        try:
            corrdata = dbh.scanCorrelationList(id)
        except Exception:
            return retdata

        for row in corrdata:
            retdata.append([row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7]])

        return retdata

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def scaneventresults(self: 'SpiderFootWebUi', id: str, eventType: str = None, filterfp: bool = False, correlationId: str = None) -> list:
        """Return all event results for a scan as JSON.

        Args:
            id (str): scan ID
            eventType (str): filter by event type
            filterfp (bool): remove false positives from search results
            correlationId (str): filter by events associated with a correlation

        Returns:
            list: scan results
        """
        retdata = []

        dbh = SpiderFootDb(self.config)

        if not eventType:
            eventType = 'ALL'

        # filterfp arrives as a string from the query; "0", "false" and "" mean off.
        if isinstance(filterfp, str):
            filterfp = filterfp.strip().lower() not in ('', '0', 'false', 'no', 'off', 'none')

        try:
            data = dbh.scanResultEvent(id, eventType, filterFp=bool(filterfp), correlationId=correlationId)
        except Exception:
            return retdata

        for row in data:
            lastseen = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[0]))
            retdata.append([
                lastseen,
                html.escape(row[1]),
                html.escape(row[2]),
                row[3],
                row[5],
                row[6],
                row[7],
                row[8],
                row[13],
                row[14],
                row[4]
            ])

        return retdata

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def scaneventresultsunique(self: 'SpiderFootWebUi', id: str, eventType: str, filterfp: bool = False) -> list:
        """Return unique event results for a scan as JSON.

        Args:
            id (str): filter search results by scan ID
            eventType (str): filter search results by event type
            filterfp (bool): remove false positives from search results

        Returns:
            list: unique search results
        """
        dbh = SpiderFootDb(self.config)
        retdata = []

        try:
            data = dbh.scanResultEventUnique(id, eventType, filterfp)
        except Exception:
            return retdata

        for row in data:
            escaped = html.escape(row[0])
            retdata.append([escaped, row[1], row[2]])

        return retdata

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def search(self: 'SpiderFootWebUi', id: str = None, eventType: str = None, value: str = None) -> list:
        """Search scans.

        Args:
            id (str): filter search results by scan ID
            eventType (str): filter search results by event type
            value (str): filter search results by event value

        Returns:
            list: search results
        """
        try:
            return self.searchBase(id, eventType, value)
        except Exception:
            return []

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def scanhistory(self: 'SpiderFootWebUi', id: str) -> list:
        """Historical data for a scan.

        Args:
            id (str): scan ID

        Returns:
            list: scan history
        """
        if not id:
            return self.jsonify_error('404', "No scan specified")

        dbh = SpiderFootDb(self.config)

        try:
            return dbh.scanResultHistory(id)
        except Exception:
            return []

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def scanelementtypediscovery(self: 'SpiderFootWebUi', id: str, eventType: str) -> dict:
        """Scan element type discovery.

        Args:
            id (str): scan ID
            eventType (str): filter by event type

        Returns:
            dict
        """
        dbh = SpiderFootDb(self.config)
        pc = dict()
        datamap = dict()
        retdata = dict()

        # Get the events we will be tracing back from
        try:
            leafSet = dbh.scanResultEvent(id, eventType)
            [datamap, pc] = dbh.scanElementSourcesAll(id, leafSet)
        except Exception:
            return retdata

        # Delete the ROOT key as it adds no value from a viz perspective
        del pc['ROOT']
        retdata['tree'] = SpiderFootHelpers.dataParentChildToTree(pc)
        retdata['data'] = datamap

        return retdata
