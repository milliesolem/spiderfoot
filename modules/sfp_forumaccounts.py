# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_forumaccounts
# Purpose:      Look usernames up on forums and communities that sit behind bot
#               challenges or login walls, through the operator's own browser
#               session (an exported cookies.txt plus that browser's User-Agent).
#
# Created:     2026-11-29
# Licence:     MIT
# -------------------------------------------------------------------------------
"""Forum Accounts (operator session).

Many game-cheat, account-trading and Turkish communities answer plain requests
with a Cloudflare, DDoS-Guard or similar browser check, or show member profiles
to logged-in members only. This module reaches them the way the operator does:

* The operator opens each site in their own browser, passes any challenge
  there, logs in with their own account where the site needs one, and exports
  the browser's cookies (Netscape cookies.txt, as yt-dlp and gallery-dl read,
  or the JSON array most cookie extensions export). The module reads that file
  and the User-Agent of the same browser. Clearance cookies are bound to that
  User-Agent and usually to the egress IP, so the scan must leave from the same
  address the browser used. docs/forum-sessions.md explains the steps.
* SpiderFoot never logs in, never submits credentials, never solves or
  automates a challenge, never impersonates a browser's TLS fingerprint and
  never runs a headless browser. It sends ordinary GET requests, to member
  lookup and profile pages only, carrying the operator's cookies.
* Each site's cookies go into their own domain-scoped cookie jar (domain and
  path as exported, only the cookies a browser would send to the site's lookup
  host, every one marked Secure), so requests sends a cookie only to the host
  it belongs to and never over plain http, also across redirects and Refresh
  headers. A lookup whose redirects leave the site's registrable domains or
  drop to http at any hop, even one that comes back to the site later, is
  discarded and the site is not used again in the scan. Cookie values
  are never logged, emitted or stored; only cookie names appear in logs.
* A session whose pages carry the engine's staff-only controls (a moderator or
  administrator account) is not used: staff see hidden activity, restricted
  profiles and warnings that members do not.
* A challenge page, a login wall or an expired session is reported once per
  site ("session for <site> missing/expired/challenged: re-export cookies from
  your browser") and the site is skipped for the rest of the scan.
* Only what a forum shows any logged-in member on a public profile is kept:
  profile URL, display name, user title, rank or usergroup banners, join date,
  last activity, post and thread counts, reputation and similar public
  counters, and links the member published. Fields are taken from named places
  in each page (whitelisted labels), never by scraping everything, so e-mail
  addresses, IP addresses, private messages, contact details and moderator-only
  data are not collected even when the operator's account could see them.
  Values that contain an e-mail or IP address are dropped as well.

Sites are declared in spiderfoot/dicts/forums.json (name, domains, category,
engine, lookup templates, markers, known account, notes). Each forum engine has
a small adapter below; the "custom" engine is a declarative escape hatch whose
markers and fields are regular expressions in the site entry.
"""

import contextlib
import datetime
import fnmatch
import html
import json
import os
import re
import stat
import time
import unicodedata
import urllib.parse
from importlib import resources

from requests.cookies import RequestsCookieJar, create_cookie

from sflib import _urlOrigin
from spiderfoot import SpiderFootEvent, SpiderFootPlugin

SITES_PACKAGE = "spiderfoot.dicts"

# The clock and sleep that pace requests to each site. Tests replace these
# module-level hooks instead of patching the time module, which every thread
# of the process (log listeners among them) shares.
_clock = time.monotonic
_sleep = time.sleep
SITES_FILE = "forums.json"

HTML_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
JSON_ACCEPT = "application/json, text/javascript, */*; q=0.01"

# A cookie file larger than this is not a cookie export.
MAX_COOKIE_FILE = 8 * 1024 * 1024

# Consecutive failed requests (no answer, 5xx) after which a site is dropped.
MAX_TRANSIENT = 3

# Consecutive unrecognised answers after which a site is dropped: an
# unrecognised bot wall must not be requested again for every username.
MAX_UNEXPECTED = 3

MAX_FIELD = 300

LABEL_RE = re.compile(r'^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?$')
TLD_RE = re.compile(r'^[a-z0-9-]{2,63}$')
COOKIE_NAME_RE = re.compile(r'^[!#$%&\'*+\-.^_`|~0-9A-Za-z\[\]]+$')
# Printable ASCII without ';' (RFC 6265 cookie-octets plus the space and
# quote browsers accept). Anything else cannot go into a Cookie header, and
# http.client would quote the offending character in its error.
COOKIE_VALUE_RE = re.compile(r'^[\x20-\x3a\x3c-\x7e]*$')
# What PHP's is_numeric() accepts once trimmed: phpBB 2 reads such a u= as a user id.
PHP_NUMERIC_RE = re.compile(r'^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$')
ASCII_DIGITS_RE = re.compile(r'^[0-9]{1,12}$')
# A reported URL: no whitespace, quotes, angle brackets or backslashes (a
# canonical link or a member's link is page content, and lands in event data).
URL_CHARS_RE = re.compile(r'^[^\s<>"\'`\\]+$')

# Query parameters that carry a session or anti-forgery token (phpBB sid,
# vBulletin s/securitytoken, XenForo _xfToken, MyBB my_post_key/logoutkey,
# WordPress nonces). They are cut from every URL that is reported.
SESSION_PARAMS = {'sid', 'sessionhash', 'phpsessid', '_xftoken', 'securitytoken', 'my_post_key', 'logoutkey',
                  '_wpnonce', 'nonce', 'csrf', 'csrf_token', 'token', 'hash', 'auth'}

# Names that are routes, not members, on sites whose profiles live at /<name>.
# A lookup there must never open a logout, settings or checkout page.
RESERVED_ROOT_NAMES = {
    'login', 'logout', 'log-out', 'logoff', 'signin', 'sign-in', 'signout', 'sign-out', 'signup', 'sign-up',
    'register', 'join', 'exit', 'quit', 'giris', 'giris-yap', 'cikis', 'cikis-yap', 'kayit', 'kayit-ol', 'uye-ol',
    'account', 'accounts', 'hesap', 'hesabim', 'settings', 'ayarlar', 'preferences', 'admin', 'administrator',
    'panel', 'dashboard', 'api', 'auth', 'oauth', 'sso', 'session', 'sessions', 'cart', 'sepet', 'basket',
    'checkout', 'odeme', 'payment', 'pay', 'order', 'orders', 'siparis', 'siparislerim', 'user', 'users',
    'profile', 'me', 'search', 'ara', 'delete', 'remove', 'unsubscribe', 'password', 'reset', 'forgot',
    'verify', 'confirm', 'activate', 'deactivate', 'notifications', 'messages', 'inbox', 'help', 'support',
    'about', 'terms', 'privacy', 'static', 'assets', 'cdn', 'media', 'upload', 'uploads', 'favicon.ico',
    'robots.txt', 'sitemap.xml', 'index', 'home', 'explore', 'magaza', 'store', 'shop', 'www',
}
EMAIL_RE = re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9.-]+')
IPV4_RE = re.compile(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])')
IPV6_RE = re.compile(r'(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){4,7}[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f:])')
NUMBER_RE = re.compile(r'^[+-]?\d[\d.,   ]*')
SITE_KEY_RE = re.compile(r'^[a-z0-9][a-z0-9-]{1,40}$')

ENGINES_WITH_ADAPTERS = ('xenforo2', 'xenforo1', 'vbulletin', 'mybb', 'phpbb2', 'phpbb3', 'custom')

# Bot walls in front of a site. Each is (what to report, test). Cookies from
# the operator's browser can clear a challenge but never a block; both stop
# the site for the scan and the message says which it was.
CHALLENGE_TITLES = [
    (re.compile(r'<title>\s*Just a moment\.\.\.', re.I), "Cloudflare challenge"),
    (re.compile(r'<title>\s*Attention Required! \| Cloudflare', re.I), "Cloudflare block (cookies cannot clear a block; run the scan from an egress where your browser reaches the site)"),
    (re.compile(r'<title>\s*Access denied \|[^<]*Cloudflare', re.I), "Cloudflare block (cookies cannot clear a block; run the scan from an egress where your browser reaches the site)"),
    (re.compile(r'<title>\s*Checking your browser', re.I), "browser check"),
    (re.compile(r'<title>\s*Verify(?:ing)? (?:You|your browser)', re.I), "browser verification"),
    (re.compile(r'<title>\s*DDoS-Guard\s*</title>', re.I), "DDoS-Guard check"),
    (re.compile(r'<title>\s*Проверка браузера', re.I), "browser check"),
    (re.compile(r'<title>\s*One moment, please\.\.\.', re.I), "browser check"),
    (re.compile(r'<title>\s*Please wait\.\.\.\s*</title>', re.I), "browser check"),
    (re.compile(r'<title>\s*Lütfen Bekleyin', re.I), "browser check"),
    (re.compile(r'<title>[^<]*lütfen bekleyiniz', re.I), "Cloudflare challenge"),
    (re.compile(r'<title>[^<]*\|\s*Güvenlik\s*</title>', re.I), "bot wall"),
    (re.compile(r'<title>\s*Access Denied\s*</title>', re.I), "bot wall (Akamai)"),
    (re.compile(r'<title>[^<]*Not available in this country', re.I), "geo-block (needs an egress in the site's country)"),
]
CHALLENGE_BODY = [
    (re.compile(r'window\._cf_chl_opt|cf_chl_opt\s*=|id="challenge-error-text"'), "Cloudflare challenge"),
    (re.compile(r'Sorry, you have been blocked'), "Cloudflare block (cookies cannot clear a block; run the scan from an egress where your browser reaches the site)"),
    (re.compile(r'/\.well-known/ddos-guard/js-challenge/|check\.ddos-guard\.net/check\.js'), "DDoS-Guard check"),
    (re.compile(r'__cwaf_chl_tk|/cwaf-cgi/'), "Cloud WAF check"),
    (re.compile(r'/\.lsrecap/recaptcha|lsrecaptcha-form'), "LiteSpeed reCAPTCHA check"),
    (re.compile(r'/_dfjs/|slowAES\.decrypt'), "JavaScript wall"),
    (re.compile(r'DiamWall'), "DiamWall check"),
    (re.compile(r'__Host-openwaf_ch'), "browser check"),
    (re.compile(r'>\s*Проверка браузера'), "browser check"),
]

# Labels (casefolded, without a trailing colon) whose values are kept, mapped
# to the field they fill. Everything else on a profile is ignored.
LABELS = {
    'joined': {'join date', 'joined', 'registration date', 'registered', 'member since', 'регистрация',
               'katılım', 'katılım tarihi', 'kayıt tarihi', 'kayıt', 'üyelik tarihi'},
    'last_active': {'last activity', 'last seen', 'last visit', 'last visited', 'last active', 'активность',
                    'был в сети', 'son görülme', 'son etkinlik', 'son aktivite', 'son ziyaret'},
    'posts': {'total posts', 'posts', 'messages', 'сообщения', 'mesajlar', 'toplam mesajlar', 'mesaj'},
    'threads': {'threads', 'total threads', 'темы', 'konular'},
    'reputation': {'reputation', 'reaction score', 'реакции', 'симпатии', 'tepkime puanı', 'tepki puanı',
                   'reaksiyon skoru', 'popularity', 'itibar'},
}
# Further public counters kept in "stats", on every engine. XenForo 2's
# memberHeader-stats block also shows "Warning points" to moderators, so it
# is filtered through this list as well.
STAT_LABELS = {
    'solutions', 'points', 'trophy points', 'likes', 'likes received', 'reactions', 'media', 'articles',
    'thanks', 'total thanks', 'vouches', 'credits', 'credibility', 'contracts completed', 'sythe gold',
    'referrals', 'awards', 'badges', 'friends', 'followers', 'following', 'elite*gold', 'trades',
    'resources', 'blogs', 'blog entries', 'questions', 'answers',
    'решения', 'баллы', 'награды', 'медиа', 'ресурсы', 'статьи',
    'çözümler', 'makaleler', 'beğeniler', 'rozetler', 'puan', 'puanlar', 'puanları', 'medya', 'bloglar',
    'blog girdileri', 'blog girdisi yorumları', 'yazılımlar', 'kaynaklar',
    'referanslar', 'değerlendirme', 'takipçi', 'takip',
}
# Labels whose values are never kept, even when a site entry names them:
# contact and personal details, and what moderators see (warnings, infractions).
NEVER = {'email', 'e-mail', 'e-mail address', 'email address', 'e-posta', 'e-posta adresi', 'ip', 'ip address',
         'ip adresi', 'msn', 'icq', 'aim', 'yahoo', 'skype', 'phone', 'telefon', 'birthday', 'date of birth',
         'doğum tarihi', 'дата рождения', 'age', 'yaş', 'возраст', 'location', 'konum', 'откуда', 'real name',
         'gerçek isim', 'gender', 'cinsiyet', 'пол',
         'warning points', 'warnings', 'warning level', 'infractions', 'infraction points', 'uyarı puanı',
         'uyarı puanları', 'uyarılar', 'баллы предупреждений', 'предупреждения'}

FIELDS = ('name', 'user_id', 'title', 'joined', 'last_active', 'posts', 'threads', 'reputation')


class SiteStop(Exception):
    """The site cannot be used for the rest of the scan."""

    def __init__(self, state, detail=''):
        super().__init__(state, detail)
        self.state = state
        self.detail = detail


class Transient(Exception):
    """No usable answer this time (no response, a server error)."""


class Unexpected(Exception):
    """An answer that is neither a profile nor a recognised not-found reply."""


class CookieFileError(Exception):
    """The cookie file cannot be used."""


class Page:
    """One fetched page: final URL, status, lower-cased headers and decoded text."""

    __slots__ = ('status', 'url', 'headers', 'text')

    def __init__(self, status, url, headers, text):
        self.status = status
        self.url = url
        self.headers = headers
        self.text = text


# ---------------------------------------------------------------------------
# Cookie files
# ---------------------------------------------------------------------------

def parse_cookie_text(text, now=None):
    """Parse a Netscape cookies.txt or a JSON cookie export.

    Args:
        text (str): file content
        now (float): current time (for expiry)

    Returns:
        tuple: (cookies, malformed, expired) where cookies is a list of dicts
            with name, value, domain (leading dot for domain cookies), host,
            path, secure, expires and http_only

    A JSON export that cannot be parsed raises CookieFileError.
    """
    now = time.time() if now is None else now
    text = (text or '').lstrip('﻿')
    head = text.lstrip()
    if head.startswith('[') or head.startswith('{'):
        entries = _json_cookie_entries(head)
    else:
        entries = _netscape_cookie_entries(text)

    cookies, malformed, expired = [], 0, 0
    for entry in entries:
        cookie = _normalise_cookie(entry)
        if cookie is None:
            malformed += 1
            continue
        if cookie['expires'] is not None and cookie['expires'] <= now:
            expired += 1
            continue
        cookies.append(cookie)
    return cookies, malformed, expired


def _netscape_cookie_entries(text):
    entries = []
    for line in text.splitlines():
        line = line.rstrip('\r\n')
        http_only = False
        if line.startswith('#HttpOnly_'):
            line = line[len('#HttpOnly_'):]
            http_only = True
        elif not line.strip() or line.lstrip().startswith('#'):
            continue
        fields = line.split('\t')
        if len(fields) != 7:
            fields = line.split(None, 6)
        if len(fields) != 7:
            entries.append(None)
            continue
        domain, flag, path, secure, expires, name, value = fields
        entries.append({
            'domain': domain, 'include_subdomains': flag.strip().upper() == 'TRUE', 'path': path,
            'secure': secure.strip().upper() == 'TRUE', 'expires': expires, 'name': name, 'value': value,
            'http_only': http_only,
        })
    return entries


def _json_cookie_entries(text):
    try:
        data = json.loads(text)
    except RecursionError:
        raise CookieFileError("not a cookies.txt file and not a JSON cookie export (nested too deeply)") from None
    except ValueError as e:
        raise CookieFileError(f"not a cookies.txt file and not valid JSON (line {getattr(e, 'lineno', '?')}, "
                              f"column {getattr(e, 'colno', '?')})") from None
    if isinstance(data, dict):
        data = data.get('cookies')
    if not isinstance(data, list):
        raise CookieFileError('a JSON cookie export must be a list of cookies or an object with a "cookies" list')

    entries = []
    for item in data:
        if not isinstance(item, dict):
            entries.append(None)
            continue
        host_only = item.get('hostOnly')
        expires = item.get('expirationDate', item.get('expires', item.get('expiry')))
        if item.get('session') is True:
            expires = None
        entries.append({
            'domain': item.get('domain'),
            'include_subdomains': None if host_only is None else not host_only,
            'path': item.get('path') or '/',
            'secure': bool(item.get('secure')),
            'expires': expires,
            'name': item.get('name'),
            'value': item.get('value'),
            'http_only': bool(item.get('httpOnly')),
        })
    return entries


def _normalise_cookie(entry):
    if not entry:
        return None
    name, value, domain = entry.get('name'), entry.get('value'), entry.get('domain')
    if not isinstance(name, str) or not COOKIE_NAME_RE.match(name):
        return None
    if not isinstance(value, str) or not COOKIE_VALUE_RE.match(value):
        return None
    if not isinstance(domain, str):
        return None

    domain = domain.strip().lower()
    dotted = domain.startswith('.')
    host = domain.lstrip('.')
    if not valid_host(host):
        return None
    # Netscape TRUE / JSON hostOnly false / a leading dot: a domain cookie,
    # sent to the domain and its subdomains. Otherwise host-only.
    if entry.get('include_subdomains') or dotted:
        cookie_domain = '.' + host
    else:
        cookie_domain = host

    path = entry.get('path') or '/'
    if not isinstance(path, str) or not path.startswith('/'):
        path = '/'

    expires = entry.get('expires')
    if expires in (None, '', '0', 0, -1, '-1'):
        expires = None
    else:
        try:
            expires = int(float(expires))
        except (TypeError, ValueError, OverflowError):
            return None
        if expires <= 0:
            expires = None

    return {
        'name': name, 'value': value, 'domain': cookie_domain, 'host': host, 'path': path,
        'secure': bool(entry.get('secure')), 'expires': expires, 'http_only': bool(entry.get('http_only')),
    }


def valid_host(host):
    """True for a host name of at least two labels (no IP addresses, no single labels)."""
    labels = host.split('.')
    if len(host) > 253 or len(labels) < 2 or not TLD_RE.match(labels[-1]):
        return False
    return all(LABEL_RE.match(label) for label in labels[:-1])


def read_cookie_file(path, now=None):
    """Read and parse a cookie file.

    Args:
        path (str): file path (~ is expanded)
        now (float): current time (for expiry)

    Returns:
        tuple: (cookies, malformed, expired, warning) where warning is a note
            about the file's permissions or None

    Raises:
        CookieFileError: missing, unreadable, too large or not a cookie export
    """
    path = os.path.expanduser(str(path))
    too_large = f"{path} is larger than {MAX_COOKIE_FILE // (1024 * 1024)} MB; export only the sites you need"
    # Open first and check what was opened: O_NONBLOCK keeps a FIFO (or a file
    # swapped for one after a stat) from blocking the scan, and fstat() sees
    # the file actually read, not whatever the path pointed to a moment ago.
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NOCTTY', 0)
    try:
        fd = os.open(path, flags)
    except OSError as e:
        raise CookieFileError(f"cannot read {path}: {e.strerror or e.__class__.__name__}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CookieFileError(f"{path} is not a regular file")
        if info.st_size > MAX_COOKIE_FILE:
            raise CookieFileError(too_large)
        chunks, size = [], 0
        while size <= MAX_COOKIE_FILE:
            chunk = os.read(fd, MAX_COOKIE_FILE + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    except OSError as e:
        raise CookieFileError(f"cannot read {path}: {e.strerror or e.__class__.__name__}") from None
    finally:
        os.close(fd)
    if size > MAX_COOKIE_FILE:
        raise CookieFileError(too_large)
    raw = b''.join(chunks)

    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        text = raw.decode('latin-1')

    warning = None
    if os.name == 'posix' and info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        warning = f"cookie file {path} can be read by other users of this machine; restrict it with chmod 600"

    cookies, malformed, expired = parse_cookie_text(text, now)
    return cookies, malformed, expired, warning


def under_domains(host, domains):
    """True when host is one of domains or a subdomain of one."""
    host = (host or '').lower().rstrip('.')
    return any(host == d or host.endswith('.' + d) for d in domains)


def off_site(url, domains):
    """Why a URL a lookup went through is not on the site, or None when it is.

    On the site means https on the default port, a plain host name that is
    one of the site's registrable domains or under one, and no user info
    (history hops are masked; see below). The origin is
    read with sflib's _urlOrigin, as fetchUrl reads it to decide where
    credentials may go: it has none when urllib.parse and requests read the
    host differently ("https://evil.example\\@forum.example/" names the forum
    to one while requests connects to evil.example), and such a URL is never
    on the site.

    Args:
        url (str): a URL from fetchUrl's 'history', or its 'realurl'
        domains (list): the site's registrable domains

    Returns:
        str: what is wrong, naming the host only ("collector.example.net,
        outside forum.example"), or None
    """
    ambiguous = "a URL that is not http(s) or whose host is unparseable or ambiguous"
    origin = _urlOrigin(url)
    if origin is None:
        return ambiguous
    scheme, host, port = origin
    if not under_domains(host, domains):
        return f"{host}, outside {', '.join(domains)}"
    # fetchUrl masks credentials in history with removeUrlCreds, which can
    # rewrite the authority: "https://sid=1@collector.example/&.forum.example/"
    # becomes "https://sid=XXX&.forum.example/", whose "host" ends in the
    # forum's domain. A forum's host is a plain host name, so anything else
    # ('=', '&', '%', ...) is never on the site.
    if not valid_host(host.rstrip('.')):
        return ambiguous
    if scheme != 'https':
        return f"plain {scheme}:// on {host}"
    if port != 443:
        return f"port {port} on {host}"
    if '@' in urllib.parse.urlsplit(url).netloc:
        # No forum redirects to a URL with user info: treat it as hostile
        # (fetchUrl's history masks user info, but keeps the '@').
        return f"a URL with user info on {host}"
    return None


def cookie_applies(cookie, host):
    """Whether a browser would send this cookie to host (domain cookies also go to subdomains)."""
    host = (host or '').lower().rstrip('.')
    if cookie['domain'].startswith('.'):
        return host == cookie['host'] or host.endswith('.' + cookie['host'])
    return host == cookie['host']


def site_jar(cookies, domains, host=None):
    """A cookie jar holding only the cookies of the given registrable domains.

    Each cookie keeps the domain and path it was exported with, so requests
    sends it only to matching hosts and paths, including after redirects.
    Every cookie is marked Secure: all sites are https-only, so a redirect or
    a Refresh header down to plain http never carries a cookie in clear text,
    whatever the exporting browser recorded.

    Python's cookie policy sends a host-only cookie to subdomains as well, so
    with host given (the one host every lookup of the site goes to) only the
    cookies a browser would send to that host are kept; cookies of sibling
    hosts never enter the jar.

    Args:
        cookies (list): cookies from parse_cookie_text()
        domains (list): the site's registrable domains
        host (str): the site's lookup host

    Returns:
        tuple: (RequestsCookieJar, sorted cookie names)
    """
    jar = RequestsCookieJar()
    names = set()
    for c in cookies:
        if not under_domains(c['host'], domains):
            continue
        if host is not None and not cookie_applies(c, host):
            continue
        rest = {'HttpOnly': None} if c['http_only'] else {}
        jar.set_cookie(create_cookie(c['name'], c['value'], domain=c['domain'], path=c['path'],
                                     secure=True, expires=c['expires'], rest=rest))
        names.add(c['name'])
    return jar, sorted(names)


# ---------------------------------------------------------------------------
# Markup helpers
# ---------------------------------------------------------------------------

def clean_text(fragment, limit=MAX_FIELD):
    """Strip tags (keeping image alt text), unescape entities and collapse whitespace."""
    if not fragment or not isinstance(fragment, str):
        return ''
    text = re.sub(r'(?is)<(script|style|svg|noscript)\b.*?</\1\s*>', ' ', fragment)
    # Text the page hides from its readers is not part of what it shows.
    text = re.sub(r'(?is)<(\w+)\b[^>]*\bstyle="[^"]*display:\s*none[^"]*"[^>]*>.*?</\1\s*>', ' ', text)
    text = re.sub(r'(?is)<br\s*/?>', ' ', text)
    text = re.sub(r'(?is)<[^>]+>', ' ', text)
    text = re.sub(r'\s+', ' ', html.unescape(text)).strip()
    return text[:limit]


def element(markup, open_re, tag, start=0):
    """Inner HTML of the first element whose opening tag matches open_re, or ''."""
    m = re.compile(open_re, re.I | re.S).search(markup or '', start)
    if not m:
        return ''
    gt = markup.find('>', m.start())
    if gt < 0:
        return ''
    if markup[gt - 1] == '/':
        return ''
    depth = 1
    for mm in re.compile(r'<(/?)' + re.escape(tag) + r'\b[^>]*?(/?)>', re.I).finditer(markup, gt + 1):
        if mm.group(1):
            depth -= 1
            if depth == 0:
                return markup[gt + 1:mm.start()]
        elif not mm.group(2):
            depth += 1
    return markup[gt + 1:gt + 1 + 20000]


def elements(markup, open_re, tag):
    """Inner HTML of every element whose opening tag matches open_re."""
    out = []
    for m in re.compile(open_re, re.I | re.S).finditer(markup or ''):
        inner = element(markup, open_re, tag, m.start())
        if inner:
            out.append(inner)
    return out


def tag_text(fragment):
    """Text of a fragment, or the alt/title of its first image when it has no text."""
    text = clean_text(fragment)
    if text:
        return text
    m = re.search(r'<img\b[^>]*\b(?:alt|title)="([^"]+)"', fragment or '', re.I)
    return clean_text(m.group(1)) if m else ''


def html_tag_attr(markup, attr):
    """An attribute of the page's <html> tag."""
    m = re.search(r'<html\b[^>]*>', markup or '', re.I | re.S)
    if not m:
        return None
    a = re.search(r'\b' + re.escape(attr) + r'\s*=\s*"([^"]*)"', m.group(0), re.I)
    return a.group(1) if a else None


def canonical_url(markup):
    m = re.search(r'<link\b[^>]*\brel=["\']canonical["\'][^>]*>', markup or '', re.I)
    if not m:
        return None
    href = re.search(r'\bhref=["\']([^"\']+)["\']', m.group(0), re.I)
    return html.unescape(href.group(1)) if href else None


def title_text(markup):
    m = re.search(r'<title[^>]*>(.*?)</title>', markup or '', re.I | re.S)
    return clean_text(m.group(1)) if m else ''


def label_key(label):
    return clean_text(label).rstrip(':').strip().casefold()


def leading_number(value):
    m = NUMBER_RE.match((value or '').strip())
    return m.group(0).strip().rstrip('.,') if m else value


def iso_date(value):
    """YYYY-MM-DD from an ISO timestamp or a Unix time; other values unchanged."""
    value = (value or '').strip()
    if re.match(r'^\d{4}-\d{2}-\d{2}', value):
        return value[:10]
    if re.match(r'^\d{9,11}$', value):
        try:
            return datetime.datetime.fromtimestamp(int(value), datetime.timezone.utc).strftime('%Y-%m-%d')
        except (OverflowError, OSError, ValueError):
            return value
    return value


def sensitive(value):
    """True when a value carries an e-mail or IP address."""
    return bool(value and (EMAIL_RE.search(value) or IPV4_RE.search(value) or IPV6_RE.search(value)))


def fold_name(value):
    """A member name compared without case, Turkish dotted and dotless i included.

    str.casefold() turns 'İ' into 'i' plus a combining dot and keeps 'ı', so
    'İbrahim'/'ibrahim' and 'IŞIK'/'ışık' would not match although every
    forum collation treats them as one name.
    """
    value = unicodedata.normalize('NFKC', value or '')
    value = value.replace('İ', 'i').replace('ı', 'i').casefold()
    return value.replace('i̇', 'i')


def scrub_url(url):
    """url without query parameters that carry a session id or an anti-forgery token."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return url
    if not parts.query:
        return url
    kept = []
    for pair in parts.query.split('&'):
        key, _, value = pair.partition('=')
        key = urllib.parse.unquote_plus(key).lower()
        if key in SESSION_PARAMS or (key == 's' and re.fullmatch(r'[0-9a-fA-F]{32}', value)):
            continue
        kept.append(pair)
    return urllib.parse.urlunsplit(parts._replace(query='&'.join(kept)))


def dl_pairs(markup):
    """(label, value HTML) of every <dt>/<dd> pair."""
    return re.findall(r'<dt\b[^>]*>(.*?)</dt>\s*<dd\b[^>]*>(.*?)</dd>', markup or '', re.I | re.S)


def map_pairs(pairs, all_stats=False):
    """Fill fields and stats from (label, value HTML) pairs, keeping only known labels."""
    fields, stats = {}, {}
    for label, value_html in pairs:
        key = label_key(label)
        if not key or key in NEVER:
            continue
        timed = re.search(r'<(?:time|abbr)\b[^>]*\b(?:datetime|data-time)="([^"]+)"', value_html or '', re.I)
        value = clean_text(value_html)
        for field, names in LABELS.items():
            if key in names:
                if field in ('joined', 'last_active') and timed:
                    value = iso_date(timed.group(1))
                if value and field not in fields:
                    fields[field] = value
                break
        else:
            if value and (all_stats or key in STAT_LABELS):
                stats.setdefault(clean_text(label).rstrip(':').strip(), value)
    return fields, stats


def public_link(href, domains):
    """href when it is an absolute http(s) link away from the site, else None."""
    href = html.unescape(href or '').strip()
    if not re.match(r'^https?://', href, re.I) or len(href) > 500 or not URL_CHARS_RE.match(href):
        return None
    try:
        parsed = urllib.parse.urlparse(href)
        host = (parsed.hostname or '').lower()
    except ValueError:
        return None
    if not host or parsed.username or parsed.password or under_domains(host, domains):
        return None
    if sensitive(urllib.parse.unquote(href)):
        return None
    return href


def published_links(fragment, domains, limit=25):
    """Absolute http(s) links in a fragment's href attributes that point away from the site."""
    links = []
    for m in re.finditer(r"\bhref\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", fragment or '', re.I):
        link = public_link(m.group(1) if m.group(1) is not None else m.group(2), domains)
        if link and link not in links:
            links.append(link)
        if len(links) >= limit:
            break
    return links


# ---------------------------------------------------------------------------
# Engine adapters
# ---------------------------------------------------------------------------

class Engine:
    """Lookup flow and page classification for one forum engine.

    Every adapter answers the same questions about a fetched page; site
    entries add their own markers (regular expressions) to each answer.
    """

    not_found_phrases = ()
    wall_phrases = ()
    # Markup that only staff (moderators, administrators) are served: the
    # staff bar or the moderator / admin control panel links. A staff session
    # sees what members cannot (hidden online status, restricted profiles,
    # warnings), so it is never used.
    staff_markers = ()

    def staff_viewer(self, page):
        return any(re.search(p, page.text) for p in self.staff_markers)

    def fetch(self, mod, site, name):
        """Fetch the profile page for name; None when the lookup already shows there is none."""
        return mod.get(site, mod.site_url(site, site['lookup']['profile'], name=name))

    def login_wall(self, page):
        return any(p in page.text for p in self.wall_phrases)

    def logged_out(self, page):
        return False

    def found(self, page):
        return False

    def not_found(self, page):
        return any(p in page.text for p in self.not_found_phrases)

    def parse(self, page, site):
        return {}


class XenForo2(Engine):
    """XenForo 2.1-2.3: GET <members route>/?username=<exact name> redirects to the profile."""

    # PAGE_CONTAINER renders the staff bar for moderators and administrators
    # only. Member content cannot carry a class attribute, so this cannot be
    # faked from a profile.
    staff_markers = (r'<div class="p-staffBar\b',)

    def template(self, page):
        return html_tag_attr(page.text, 'data-template')

    def login_wall(self, page):
        template = self.template(page)
        return template == 'login' or (template == 'error' and page.status == 403)

    def logged_out(self, page):
        return html_tag_attr(page.text, 'data-logged-in') == 'false'

    def found(self, page):
        return self.template(page) == 'member_view' and 'class="memberHeader-name"' in page.text

    def not_found(self, page):
        template = self.template(page)
        if template in ('member_notable', 'member_list', 'members_list') and 'blockMessage--error' in page.text:
            return True
        return template == 'error' and page.status == 404

    def parse(self, page, site):
        text = page.text
        start = text.find('class="memberHeader')
        if start < 0:
            return {}
        ends = [i for i in (text.find('block-tabHeader', start), text.find('js-memberTabPanes', start)) if i > 0]
        region = text[start:min(ends) if ends else start + 30000]

        h1 = element(region, r'<h1 class="memberHeader-name"', 'h1')
        profile = {'name': tag_text(h1)}
        uid = re.search(r'data-user-id="(\d+)"', h1)
        if uid:
            profile['user_id'] = uid.group(1)
        profile['title'] = clean_text(element(region, r'<span class="userTitle"', 'span'))
        banners = element(region, r'<div class="memberHeader-banners"', 'div')
        profile['ranks'] = [r for r in (tag_text(b) for b in elements(banners, r'<em class="userBanner', 'em')) if r]

        dates = re.findall(r'<dl class="pairs pairs--inline">\s*<dt>(.*?)</dt>\s*<dd[^>]*>\s*<time\b[^>]*\bdatetime="([^"]+)"',
                           region, re.S)
        for label, stamp in dates:
            key = label_key(label)
            for field in ('joined', 'last_active'):
                if key in LABELS[field] and field not in profile:
                    profile[field] = iso_date(stamp)
        if dates and 'joined' not in profile and 'last_active' not in profile:
            # Labels in a language not listed: the header holds Joined, then Last seen.
            profile['joined'] = iso_date(dates[0][1])
            if len(dates) > 1:
                profile['last_active'] = iso_date(dates[1][1])

        stats_html = element(region, r'<div class="memberHeader-stats"', 'div')
        fields, stats = map_pairs(dl_pairs(stats_html))
        for field in ('posts', 'threads', 'reputation'):
            if fields.get(field):
                profile[field] = leading_number(fields[field])
        profile['stats'] = stats
        return profile


class XenForo1(Engine):
    """XenForo 1.x: GET /members/?username=<exact name> answers 303 to the profile."""

    not_found_phrases = ("The specified member cannot be found. Please enter a member's entire name.",
                         "The requested member could not be found.")
    wall_phrases = ("You must be logged-in to do that.",)
    staff_markers = (r'<div id="moderatorBar"',)

    def is_xf1(self, page):
        return html_tag_attr(page.text, 'id') == 'XenForo'

    def login_wall(self, page):
        if not self.is_xf1(page):
            return False
        if any(p in page.text for p in self.wall_phrases):
            return True
        return page.status == 403 and 'id="pageLogin"' in page.text

    def logged_out(self, page):
        return self.is_xf1(page) and 'LoggedOut' in (html_tag_attr(page.text, 'class') or '').split()

    def found(self, page):
        return self.is_xf1(page) and 'class="profilePage"' in page.text and 'itemprop="name"' in page.text

    def not_found(self, page):
        # Only the error phrase (or the entry's own not_found marker) counts.
        # Any other page that stayed on /members/?username= (a permission
        # error, a flood check, an add-on's member list) is unexpected, never
        # a silent "no such member".
        return self.is_xf1(page) and any(p in page.text for p in self.not_found_phrases)

    def parse(self, page, site):
        text = page.text
        start = text.find('class="profilePage"')
        region = text[start:start + 60000] if start >= 0 else text
        profile = {
            'name': tag_text(element(region, r'<h1\b[^>]*itemprop="name"', 'h1')),
            'title': clean_text(element(region, r'<span class="userTitle"', 'span')),
        }
        info = element(region, r'<div class="section infoBlock"', 'div')
        fields, stats = map_pairs(dl_pairs(info))
        for field in ('joined', 'last_active', 'posts', 'threads', 'reputation'):
            if fields.get(field):
                profile[field] = leading_number(fields[field]) if field in ('posts', 'threads', 'reputation') else fields[field]
        if not profile.get('last_active'):
            seen = re.search(r'<dl class="pairsInline lastActivity">.*?<abbr\b[^>]*\bdata-time="(\d+)"', region, re.S)
            if seen:
                profile['last_active'] = iso_date(seen.group(1))
        uid = re.search(r'/members/[^/"]*?\.?(\d+)/', canonical_url(text) or page.url)
        if uid:
            profile['user_id'] = uid.group(1)
        profile['stats'] = stats
        return profile


class VBulletin(Engine):
    """vBulletin 3.8 and 4.2: GET member.php?username=<name, in the board's charset>."""

    not_found_phrases = ("This user has not registered and therefore does not have a profile to view.",)
    wall_phrases = ("You are not logged in or you do not have permission to access this page.",
                    "Foruma giriş yapmadınız yada bu sayfayı görüntüleme yetkiniz yok")
    # The footer's Admin / Mod links ($show['admincplink'], $show['modcplink']).
    # They are relative; links in member content always carry a scheme.
    staff_markers = (r'href="(?:\./)?(?:modcp|admincp)/index\.php',)

    def logged_out(self, page):
        return bool(re.search(r'SECURITYTOKEN\s*=\s*"guest"|name="securitytoken" value="guest"', page.text))

    def found(self, page):
        return 'id="username_box"' in page.text or 'class="member_username' in page.text

    def parse(self, page, site):
        text = page.text
        profile = {}
        box = element(text, r'<td\b[^>]*id="username_box"', 'td')
        if box:
            h1 = element(box, r'<h1\b', 'h1')
            h1 = re.sub(r'(?is)<span class="smallfont">.*?</span>', ' ', h1)
            profile['name'] = tag_text(h1)
            profile['title'] = clean_text(element(box, r'<h2\b', 'h2'))
            rep = re.search(r'<div id="reputation">\s*<img\b[^>]*\balt="([^"]*)"', box)
            if rep:
                profile['reputation'] = clean_text(rep.group(1))
        else:
            start = text.find('class="member_username')
            region = text[max(0, start - 200):start + 6000]
            profile['name'] = tag_text(element(region, r'<span class="member_username', 'span'))
            titles = [clean_text(t) for t in elements(region, r'<span class="usertitle', 'span')]
            profile['title'] = next((t for t in titles if t), '')
            profile['ranks'] = [r for r in (clean_text(x) for x in elements(region, r'<span class="rank"', 'span')) if r]
            rep = re.search(r'<span class="member_reputation" title="([^"]*)"', region)
            if rep:
                profile['reputation'] = clean_text(rep.group(1))
        if profile.get('reputation') and profile.get('name'):
            # "5$andimyours DEFINES UNKNOWNCHEATS", "imare is on a distinguished road"
            rep = profile['reputation']
            if rep.casefold().startswith(profile['name'].casefold() + ' '):
                profile['reputation'] = rep[len(profile['name']) + 1:]

        pairs = dl_pairs(text)
        pairs += re.findall(r'<span class="shade">([^<]*)</span>(.*?)</(?:li|div)>', text, re.S)
        fields, stats = map_pairs(pairs)
        for field in ('joined', 'last_active', 'posts', 'threads'):
            if fields.get(field):
                profile[field] = leading_number(fields[field]) if field in ('posts', 'threads') else fields[field]
        profile['stats'] = stats

        uid = re.search(r'member\.php\?(?:[^"\']*&(?:amp;)?)?u=(\d+)|/members/(\d+)(?:-|\.html)', canonical_url(text) or page.url)
        if uid:
            profile['user_id'] = uid.group(1) or uid.group(2)
        return profile


class MyBB(Engine):
    """MyBB 1.8: name -> uid through xmlhttp.php?action=get_users, then member.php?action=profile&uid=.

    Never send member.php?action=profile&username=: MyBB ignores the name and
    shows a logged-in viewer their own profile.
    """

    not_found_phrases = ("The member you specified is either invalid or doesn't exist.",
                         "There were no members found with the search criteria you entered.")
    wall_phrases = ("You are either not logged in or do not have permission to view this page.",)
    # header_welcomeblock_member_moderator / _admin. MyCode links carry
    # class="mycode_url", so member content cannot produce these.
    staff_markers = (r'<a\b[^>]*\bclass="(?:modcp|admincp)"',)

    def fetch(self, mod, site, name):
        lookup = site['lookup']
        if 'users' not in lookup:
            return mod.get(site, mod.site_url(site, lookup['profile'], name=name))

        if len(name) < 2:
            return None
        page = mod.get(site, mod.site_url(site, lookup['users'], name=name), accept=JSON_ACCEPT)
        try:
            users = json.loads(page.text)
        except (ValueError, RecursionError):
            mod.evaluate_wall(site, self, page)
            raise Unexpected(f"user search answered HTTP {page.status} with something other than JSON") from None
        if not isinstance(users, list):
            raise Unexpected(f"user search answered HTTP {page.status} with JSON that is not a list")

        # get_users is a prefix search (LIKE 'name%', 15 rows by username):
        # only the row whose name is the one looked up counts. MyBB escapes
        # the names it returns.
        wanted = fold_name(name)
        for user in users:
            if not isinstance(user, dict) or fold_name(html.unescape(str(user.get('id', '')))) != wanted:
                continue
            uid = str(user.get('uid', ''))
            if not ASCII_DIGITS_RE.match(uid):
                # A board whose get_users gives names only: the member exists,
                # but there is no safe way to their profile. Never "not found".
                raise Unexpected("the user search names the member but gives no numeric uid")
            return mod.get(site, mod.site_url(site, lookup['profile'], name=name, uid=uid))
        return None

    def logged_out(self, page):
        return 'member.php?action=login' in page.text and 'logoutkey=' not in page.text

    def found(self, page):
        return bool(re.search(r'<title>[^<]*Profile of [^<]+</title>', page.text))

    def parse(self, page, site):
        m = re.search(r'<title>[^<]*Profile of ([^<]+?)</title>', page.text)
        profile = {'name': clean_text(m.group(1)) if m else ''}
        uid = re.search(r'[?&]uid=(\d+)', page.url)
        if uid:
            profile['user_id'] = uid.group(1)
        return profile


class PhpBB2(Engine):
    """phpBB 2.0: GET profile.php?mode=viewprofile&u=<name>; an all-digit value is read as a user id."""

    not_found_phrases = ("Sorry, but that user does not exist.",)
    # The footer's "Go to Administration Panel" (relative; member links carry a scheme).
    staff_markers = (r'href="(?:\./)?admin/index\.php',)

    def fetch(self, mod, site, name):
        # get_userdata() reads any is_numeric() value ("1234", "1e3", "12.5")
        # as a user id, so such a name would open some other member's profile.
        if PHP_NUMERIC_RE.match(name.strip()):
            return None
        return super().fetch(mod, site, name)

    def logged_out(self, page):
        return 'login.php?logout=true' not in page.text and 'login.php' in page.text

    def found(self, page):
        return bool(re.search(r'Viewing profile :: ', page.text))

    def parse(self, page, site):
        text = page.text
        m = re.search(r'Viewing profile :: ([^<]+)<', text)
        profile = {'name': clean_text(m.group(1)) if m else ''}
        rank = re.search(r'<span class="postdetails">(.*?)</span>', text, re.S)
        if rank:
            profile['title'] = clean_text(rank.group(1))
        pairs = re.findall(r'<span class="gen">([^<]+?)(?::|:&nbsp;)?</span></td>\s*<td\b[^>]*>(.*?)</td>', text, re.S)
        fields, stats = map_pairs(pairs)
        for field in ('joined', 'posts', 'reputation'):
            if fields.get(field):
                profile[field] = leading_number(fields[field]) if field != 'joined' else fields[field]
        profile['stats'] = stats
        for label, value in pairs:
            if label_key(label) == 'website':
                profile['links'] = published_links(value, site['domains'])
        uid = re.search(r'[?&](?:amp;)?u=(\d+)', canonical_url(text) or '')
        if uid:
            profile['user_id'] = uid.group(1)
        return profile


class PhpBB3(Engine):
    """phpBB 3.x: GET memberlist.php?mode=viewprofile&un=<name> (matched on username_clean)."""

    not_found_phrases = ("The requested user does not exist.",)
    wall_phrases = ("The board requires you to be registered and logged in to view profiles.",
                    "You are not authorised to view the member list or profiles.")
    # The header's Moderator Control Panel (U_MCP) and the footer's ACP link.
    # Both are relative; BBCode links always carry a scheme.
    staff_markers = (r'href="\./mcp\.php', r'href="\./adm/index\.php')

    def logged_out(self, page):
        return 'mode=logout' not in page.text and 'ucp.php?mode=login' in page.text

    def found(self, page):
        return 'class="left-box details profile-details"' in page.text

    def parse(self, page, site):
        text = page.text
        details = element(text, r'<dl class="left-box details profile-details"', 'dl')
        profile = {}
        for label, value in dl_pairs(details):
            key = label_key(label)
            if key == 'username':
                profile['name'] = tag_text(element(value, r'<span\b', 'span') or value)
            elif key == 'rank':
                profile['title'] = tag_text(value)
            elif key == 'groups':
                groups = [clean_text(g) for g in re.findall(r'<option\b[^>]*>(.*?)</option>', value, re.S)]
                profile['ranks'] = [g for g in groups if g] or ([clean_text(value)] if clean_text(value) else [])
        if not profile.get('title'):
            rank = re.search(r'<dd style="text-align: center;"><img\b[^>]*\balt="([^"]+)"', text)
            if rank:
                profile['title'] = clean_text(rank.group(1))

        start = text.find('<h3>User statistics</h3>')
        stats_html = element(text, r'<dl class="details"', 'dl', start) if start >= 0 else ''
        fields, stats = map_pairs(dl_pairs(stats_html))
        for field in ('joined', 'last_active', 'posts', 'reputation'):
            if fields.get(field):
                profile[field] = leading_number(fields[field]) if field in ('posts', 'reputation') else fields[field]
        profile['stats'] = stats

        for label, value in dl_pairs(text):
            if label_key(label) == 'website':
                profile['links'] = published_links(value, site['domains'])
                break
        uid = re.search(r'[?&](?:amp;)?u=(\d+)', canonical_url(text) or '')
        if uid:
            profile['user_id'] = uid.group(1)
        return profile


class Custom(Engine):
    """A one-off site described entirely by markers and fields in its entry."""


ENGINES = {
    'xenforo2': XenForo2(),
    'xenforo1': XenForo1(),
    'vbulletin': VBulletin(),
    'mybb': MyBB(),
    'phpbb2': PhpBB2(),
    'phpbb3': PhpBB3(),
    'custom': Custom(),
}


def load_sites():
    """The site list bundled with SpiderFoot (spiderfoot/dicts/forums.json)."""
    with resources.files(SITES_PACKAGE).joinpath(SITES_FILE).open('r', encoding='utf-8') as f:
        return json.load(f)


def site_problem(site, categories):
    """Why a site entry cannot be used, or None."""
    if not isinstance(site, dict):
        return "entry is not an object"
    for key in ('key', 'name', 'url', 'domains', 'category', 'engine', 'lookup'):
        if not site.get(key):
            return f"missing {key}"
    if not SITE_KEY_RE.match(site['key']):
        return "bad key"
    if site['engine'] not in ENGINES:
        return f"unknown engine {site['engine']}"
    if site['category'] not in categories:
        return f"unknown category {site['category']}"
    if site.get('login', 'optional') not in ('optional', 'required'):
        return "login must be optional or required"
    parsed = urllib.parse.urlparse(site['url'])
    if parsed.scheme != 'https' or not parsed.hostname or parsed.path not in ('', '/'):
        return "url must be https://<host> with no path"
    if not isinstance(site['domains'], list) or not under_domains(parsed.hostname, site['domains']):
        return "url host is outside its domains"
    lookup = site['lookup']
    if not isinstance(lookup, dict) or not isinstance(lookup.get('profile'), str):
        return "lookup needs a profile template"
    for template in lookup.values():
        if not isinstance(template, str) or not template.startswith('/'):
            return "lookup templates must be paths starting with /"
    markers = site.get('markers', {})
    fields = site.get('fields', {})
    for group in (markers, fields):
        for value in group.values():
            for pattern in (value if isinstance(value, list) else [value]):
                if isinstance(pattern, str):
                    try:
                        re.compile(pattern)
                    except re.error as e:
                        return f"bad regular expression {pattern[:40]!r}: {e}"
    if site['engine'] == 'custom':
        if not markers.get('found') and not markers.get('found_url'):
            return "custom sites need found markers"
        if not (fields.get('name') or any('(?P<name>' in p for p in _as_list(markers.get('found')) + _as_list(markers.get('found_url')))):
            return "custom sites need a way to read the member's name"
    return None


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _search(patterns, text):
    for pattern in _as_list(patterns):
        m = re.search(pattern, text or '', re.S)
        if m:
            return m
    return None


class sfp_forumaccounts(SpiderFootPlugin):

    meta = {
        'name': "Forum Accounts (operator session)",
        'summary': "Find accounts on game-cheat, account-trading, hacking and Turkish forums that sit behind bot "
        "challenges or login walls, using cookies exported from your own logged-in browser.",
        'flags': ["slow"],
        'useCases': ["Footprint", "Investigate"],
        'categories': ["Social Media"],
        'dataSource': {
            'website': "https://github.com/yt-dlp/yt-dlp/wiki/FAQ#how-do-i-pass-cookies-to-yt-dlp",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://curl.se/docs/http-cookies.html",
                "https://github.com/yt-dlp/yt-dlp/wiki/Extractors#exporting-youtube-cookies",
            ],
            'description': "Operator-session lookups on about forty forums and communities (UnknownCheats, OGU, "
            "MPGH, elitepvpers, Hack Forums, Cracked, BlackHatWorld, Sythe, BlastHack, YouGame, Ekşi Sözlük, "
            "Technopat, TurkHackTeam and others) that block plain requests with Cloudflare, DDoS-Guard or similar "
            "challenges, or show profiles to members only. There is no API key: you open each site in your own "
            "browser, pass any challenge and log in with your own account, then export that browser's cookies "
            "(cookies.txt or a JSON cookie export) and give SpiderFoot the file and the browser's User-Agent. "
            "Challenge clearance is tied to that User-Agent and usually to your IP address, so run the scan from "
            "the same network. SpiderFoot only sends ordinary read-only GET requests to member lookup and profile "
            "pages with those cookies, scoped to each cookie's own domain; it never logs in, solves a challenge or "
            "posts anything, and when a site challenges it or the session has expired it tells you to re-export "
            "the cookies and stops using that site for the scan. Only public profile fields are kept "
            "(profile URL, name, title, rank, join date, last activity, post counts, reputation and links the "
            "member published). Some forums show a member who viewed their profile, so use a dedicated account. "
            "See docs/forum-sessions.md.",
        }
    }

    opts = {
        'cookie_file': '',
        'browser_user_agent': '',
        'sites': '',
        'categories': '',
        'delay': 5,
        'max_lookups': 20,
        'emit_details': True,
        'username_details': False,
        'max_links': 10,
        'min_username_length': 3,
    }

    optdescs = {
        'cookie_file': "Path to the cookies exported from your own browser after passing each site's challenge and "
        "logging in (Netscape cookies.txt, or a JSON array of cookies). Keep it private (chmod 600). "
        "Only sites with cookies in this file are checked.",
        'browser_user_agent': "The exact User-Agent string of the browser the cookies came from. Challenge "
        "clearance cookies only work with that User-Agent, and from the same IP address.",
        'sites': "Only check these sites, comma-separated keys or names from spiderfoot/dicts/forums.json "
        "(for example: unknowncheats,ogu,eksisozluk). Leave empty to check every site that has cookies.",
        'categories': "Only check sites in these categories or tags, comma-separated "
        "(cheats, account-trading, hacking, modding, marketplace, turkish, russian). Leave empty for all.",
        'delay': "Seconds to wait between two requests to the same site.",
        'max_lookups': "Maximum number of usernames to look up per scan (each costs one or two requests per site).",
        'emit_details': "Also report the public profile fields (title, rank, join date, last activity, counts), "
        "the links the member published (see username_details) and the parsed fields as raw data.",
        'username_details': "Also report the links the member published as LINKED_URL_EXTERNAL. Every account here is found "
        "only because its name equals a USERNAME, so it is often someone else who shares the name, and other modules "
        "search and follow what is reported. The links stay in the raw data either way.",
        'max_links': "Maximum number of published links to report per profile.",
        'min_username_length': "Skip usernames shorter than this.",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.prepared = False
        self.sites = []
        self.categories = {}
        self.jars = {}
        self.cookie_names = {}
        self.stopped = {}
        self.warned = set()
        self.last_request = {}
        self.transient = {}
        self.unexpected = {}
        self.lookups = 0

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["USERNAME"]

    def producedEvents(self):
        return ["ACCOUNT_EXTERNAL_OWNED", "DESCRIPTION_ABSTRACT", "LINKED_URL_EXTERNAL", "RAW_RIR_DATA"]

    # ---- plumbing ----

    def warnOnce(self, key, msg):
        if key in self.warned:
            return
        self.warned.add(key)
        self.error(msg)

    @staticmethod
    def option_set(value):
        return {v.strip().casefold() for v in str(value or '').split(',') if v.strip()}

    def prepare(self):
        """Load the site list and the cookie file, and build one cookie jar per usable site.

        Returns:
            bool: whether any site can be checked
        """
        if self.prepared:
            return bool(self.jars)
        self.prepared = True

        try:
            data = load_sites()
        except (OSError, ValueError) as e:
            self.error(f"Cannot load {SITES_FILE}: {e}")
            return False
        self.categories = data.get('categories', {})
        for site in data.get('sites', []):
            problem = site_problem(site, self.categories)
            if problem:
                self.error(f"Skipping forums.json entry {site.get('key') if isinstance(site, dict) else site!r}: {problem}")
                continue
            self.sites.append(site)

        path = str(self.opts.get('cookie_file') or '').strip()
        if not path:
            self.error("No cookie_file set: export the cookies of your logged-in browser (cookies.txt) and set "
                       "cookie_file and browser_user_agent. See docs/forum-sessions.md.")
            return False
        if not str(self.opts.get('browser_user_agent') or '').strip():
            self.error("No browser_user_agent set: give the exact User-Agent of the browser the cookies came from; "
                       "challenge clearance and many forum sessions only work with it.")
            return False

        try:
            cookies, malformed, expired, warning = read_cookie_file(path)
        except CookieFileError as e:
            self.error(f"Cannot use the cookie file: {e}")
            return False
        if warning:
            self.error(warning)
        if malformed:
            self.debug(f"Ignored {malformed} malformed lines or entries in the cookie file")
        if expired:
            self.debug(f"Ignored {expired} expired cookies in the cookie file")

        wanted = self.option_set(self.opts.get('sites'))
        cats = self.option_set(self.opts.get('categories'))
        known = {s['key'] for s in self.sites} | {s['name'].casefold() for s in self.sites}
        for name in sorted(wanted - known):
            self.error(f"Unknown site {name!r} in the sites option; see spiderfoot/dicts/forums.json for the keys")

        for site in self.sites:
            if wanted and site['key'] not in wanted and site['name'].casefold() not in wanted:
                continue
            if cats and site['category'] not in cats and not cats & {t.casefold() for t in site.get('tags', [])}:
                continue
            jar, names = site_jar(cookies, site['domains'], urllib.parse.urlparse(site['url']).hostname)
            if not names:
                if wanted:
                    self.report_stop(site, SiteStop('missing', f"the cookie file has no cookies for {', '.join(site['domains'])}"))
                else:
                    self.debug(f"No cookies for {site['name']}; not checking it")
                continue
            if site.get('login') == 'required' and not self.has_login_cookies(site, names):
                self.report_stop(site, SiteStop('missing', "it shows profiles to logged-in members only, and none of its "
                                                f"login cookies ({', '.join(site.get('login_cookies', []))}) is in the file"))
                continue
            self.jars[site['key']] = jar
            self.cookie_names[site['key']] = names
            self.debug(f"Using cookies {', '.join(names)} for {site['name']}")

        if not self.jars:
            self.error("The cookie file has no usable cookies for any supported site; export them from the browser "
                       "you logged in with (see docs/forum-sessions.md).")
            return False
        return True

    @staticmethod
    def has_login_cookies(site, names):
        patterns = site.get('login_cookies', [])
        return any(fnmatch.fnmatchcase(n, p) for n in names for p in patterns)

    def report_stop(self, site, stop):
        """Report once why a site is not used for the rest of the scan."""
        if site['key'] in self.stopped:
            return
        self.stopped[site['key']] = stop.state
        detail = f" ({stop.detail})" if stop.detail else ''
        if stop.state in ('missing', 'expired', 'challenged'):
            msg = f"session for {site['name']} {stop.state}: re-export cookies from your browser{detail}"
        elif stop.state == 'staff':
            msg = (f"session for {site['name']} is a staff account, which sees what members cannot (hidden activity, "
                   f"restricted profiles, warnings): log in with a regular member account and re-export cookies "
                   f"from your browser{detail}")
        elif stop.state == 'unexpected':
            msg = f"{site['name']} keeps giving answers the module does not recognise{detail}"
        elif stop.state == 'ratelimited':
            msg = f"{site['name']} is rate limiting this scan{detail}"
        elif stop.state == 'offsite':
            msg = f"{site['name']} redirected the lookup off the site{detail}; the answer was discarded"
        else:
            msg = f"{site['name']} is not answering{detail}"
        self.error(f"{msg}. Skipping {site['name']} for the rest of this scan.")

    def site_url(self, site, template, name=None, uid=None):
        """Build a lookup URL from a template; {name} is percent-encoded in the site's charset."""
        path = template
        if '{name}' in path:
            value = self.transform(site, name)
            try:
                encoded = urllib.parse.quote(value, safe='', encoding=site.get('charset', 'utf-8'), errors='strict')
            except UnicodeEncodeError:
                raise Unexpected("the name cannot be written in the site's character set") from None
            path = path.replace('{name}', encoded)
        if '{uid}' in path:
            path = path.replace('{uid}', urllib.parse.quote(str(uid), safe=''))
        return site['url'].rstrip('/') + path

    @staticmethod
    def transform(site, name):
        value = name
        for step in site.get('name_transform', []):
            if step == 'lower':
                # str.lower() turns 'İ' into 'i' plus a combining dot.
                value = value.replace('İ', 'i').lower()
            elif step == 'spaces-to-hyphens':
                value = re.sub(r'\s+', '-', value.strip())
        return value

    def canon(self, site, name):
        value = unicodedata.normalize('NFKC', urllib.parse.unquote(name or '')).strip()
        value = re.sub(r'\s+', ' ', value)
        return fold_name(self.transform(site, value))

    def name_usable(self, site, name):
        """Whether a name can exist on the site (its pattern and character set) and is not one of its routes."""
        pattern = site.get('name_pattern')
        if pattern and not re.search(pattern, name):
            return False
        value = self.transform(site, name)
        try:
            value.encode(site.get('charset', 'utf-8'))
        except UnicodeEncodeError:
            return False
        # Profiles at /<name>: a name that is one of the site's own routes
        # (logout, settings, checkout, ...) is never requested.
        if any(re.match(r'^/\{name\}(?:$|[/?#.])', t) for t in site['lookup'].values()):
            if value.casefold() in RESERVED_ROOT_NAMES or name.casefold() in RESERVED_ROOT_NAMES:
                return False
        return True

    def get(self, site, url, accept=HTML_ACCEPT):
        """GET one URL of a site with its cookies, after the site's delay.

        Args:
            site (dict): site entry
            url (str): URL on the site
            accept (str): Accept header

        Returns:
            Page: the answer

        Raises:
            SiteStop: a challenge, a rate limit or an off-site redirect
            Transient: no answer or a server error
        """
        delay = max(0.0, float(self.opts.get('delay') or 0))
        last = self.last_request.get(site['key'])
        if last is not None and delay:
            wait = delay - (_clock() - last)
            if wait > 0:
                _sleep(wait)
        self.last_request[site['key']] = _clock()

        res = self.sf.fetchUrl(
            url,
            cookies=self.jars[site['key']],
            timeout=self.opts.get('_fetchtimeout', 15),
            useragent=str(self.opts['browser_user_agent']).strip(),
            headers={'Accept': accept},
        )
        if not res or res.get('code') is None:
            raise Transient("no response")
        try:
            status = int(res['code'])
        except (TypeError, ValueError):
            raise Transient(f"unparseable HTTP status {res.get('code')!r}") from None

        final = res.get('realurl') or url
        # Every hop counts, not only the URL that answered: a chain that left
        # the site or dropped to http on the way and came back may carry a
        # page, or a redirect target, that the other host chose.
        for hop in res.get('history') or []:
            problem = off_site(hop, site['domains'])
            if problem:
                raise SiteStop('offsite', f"via {problem}")
        problem = off_site(final, site['domains'])
        if problem:
            raise SiteStop('offsite', f"to {problem}")

        headers = res.get('headers') or {}
        content = res.get('content')
        if isinstance(content, bytes):
            content = content.decode(site.get('charset', 'utf-8'), errors='replace')
        page = Page(status, final, headers, content or '')

        reason = self.challenge(site, page)
        if reason:
            raise SiteStop('challenged', f"HTTP {status}, {reason}")
        if status == 429:
            retry = headers.get('retry-after')
            raise SiteStop('ratelimited', f"HTTP 429{', retry after ' + retry + ' s' if retry else ''}")
        if status >= 500:
            raise Transient(f"HTTP {status}")
        return page

    def challenge(self, site, page):
        """What kind of bot wall a page is, or None."""
        if page.headers.get('cf-mitigated', '').lower() == 'challenge':
            return "Cloudflare challenge"
        if 'ddos-guard' in page.headers.get('server', '').lower() and page.status in (403, 503):
            return "DDoS-Guard check"
        if page.status == 513:
            return "browser check"
        head = page.text[:20000]
        m = _search(site.get('markers', {}).get('challenge'), head)
        if m:
            return "challenge page"
        if page.status in (200, 403, 429, 503) or len(page.text) < 4096:
            for regex, reason in CHALLENGE_TITLES:
                if regex.search(head):
                    return reason
            if page.status in (403, 429, 503) or len(page.text) < 20000:
                for regex, reason in CHALLENGE_BODY:
                    if regex.search(head):
                        return reason
        return None

    def evaluate_wall(self, site, engine, page):
        """Raise SiteStop when the page is a login wall."""
        markers = site.get('markers', {})
        if engine.login_wall(page) or _search(markers.get('login_wall'), page.text):
            names = self.cookie_names.get(site['key'], [])
            state = 'expired' if self.has_login_cookies(site, names) else 'missing'
            raise SiteStop(state, f"HTTP {page.status}, the site asked to log in")

    def check_site(self, site, name):
        """Look one name up on one site.

        Args:
            site (dict): site entry
            name (str): username

        Returns:
            dict: the public profile fields, or None when there is no such member

        Raises:
            SiteStop, Transient, Unexpected
        """
        engine = ENGINES[site['engine']]
        page = engine.fetch(self, site, name)
        if page is None:
            return None
        return self.evaluate(site, engine, page, name)

    def evaluate(self, site, engine, page, name):
        """Classify a fetched profile page: a profile, no such member, or a reason to stop."""
        markers = site.get('markers', {})
        self.evaluate_wall(site, engine, page)
        if engine.staff_viewer(page) or _search(markers.get('staff'), page.text):
            raise SiteStop('staff', f"HTTP {page.status}, the page carries the moderator or admin controls")

        if page.status == 200 and self.is_found(site, engine, page):
            profile = self.parse(site, engine, page)
            if not profile.get('name'):
                raise Unexpected(f"HTTP {page.status}, a profile page without a member name")
            if self.canon(site, profile['match']) != self.canon(site, name):
                raise Unexpected(f"HTTP {page.status}, the profile shown is for a different member")
            return profile

        # Cookies with a login session were sent, yet the page is a logged-out one.
        logged_out = engine.logged_out(page) or bool(_search(markers.get('logged_out'), page.text))
        if logged_out and self.has_login_cookies(site, self.cookie_names.get(site['key'], [])):
            raise SiteStop('expired', f"HTTP {page.status}, the page shows you logged out")

        if engine.not_found(page) or self.custom_not_found(site, page):
            return None
        raise Unexpected(f"HTTP {page.status}, neither a profile nor a not-found page")

    @staticmethod
    def is_found(site, engine, page):
        """Whether a page is a member profile (the engine's test and the entry's markers)."""
        markers = site.get('markers', {})
        found = engine.found(page)
        if markers.get('found'):
            found = found or bool(_search(markers['found'], page.text))
        elif site['engine'] == 'custom':
            found = bool(markers.get('found_url'))
        if found and markers.get('found_url'):
            return bool(_search(markers['found_url'], page.url))
        return found

    @staticmethod
    def custom_not_found(site, page):
        markers = site.get('markers', {})
        statuses = markers.get('not_found_status', [])
        patterns = markers.get('not_found')
        if statuses and page.status in statuses:
            return not patterns or bool(_search(patterns, page.text))
        if patterns and not statuses:
            return bool(_search(patterns, page.text))
        return False

    def parse(self, site, engine, page):
        """The engine's fields, overridden and extended by the entry's own field patterns."""
        profile = engine.parse(page, site)
        fields = site.get('fields', {})
        text = page.text

        for field in FIELDS:
            pattern = fields.get(field)
            if not pattern:
                continue
            m = _search(pattern, text)
            if m:
                value = clean_text(m.group(1)) if m.groups() else ''
                if not value:
                    m2 = re.search(r'\b(?:alt|title)="([^"]+)"', m.group(1) or '') if m.groups() else None
                    value = clean_text(m2.group(1)) if m2 else ''
                if field in ('posts', 'threads', 'reputation'):
                    value = leading_number(value)
                if field in ('joined', 'last_active'):
                    value = iso_date(value)
                profile[field] = value

        if fields.get('ranks'):
            ranks = []
            for pattern in _as_list(fields['ranks']):
                for m in re.finditer(pattern, text, re.S):
                    rank = clean_text(m.group(1))
                    if rank and rank not in ranks:
                        ranks.append(rank)
            profile['ranks'] = ranks

        stats = dict(profile.get('stats') or {})
        for label, pattern in (fields.get('stats') or {}).items():
            if label.casefold() in NEVER:
                continue
            m = _search(pattern, text)
            if m and clean_text(m.group(1)):
                stats[label] = leading_number(clean_text(m.group(1)))
        profile['stats'] = stats

        links = list(profile.get('links') or [])
        for pattern in _as_list(fields.get('links')):
            for m in re.finditer(pattern, text, re.S):
                for link in published_links(m.group(1), site['domains']):
                    if link not in links:
                        links.append(link)
        for pattern in _as_list(fields.get('link_values')):
            for m in re.finditer(pattern, text, re.S):
                link = public_link(m.group(1), site['domains'])
                if link and link not in links:
                    links.append(link)
        profile['links'] = links

        # The name a lookup is checked against: the markers' (?P<name>) group
        # when they have one (handles in URLs), else the displayed name.
        match = profile.get('name') or ''
        for patterns, subject in ((markers_found_url(site), page.url), (markers_found(site), text)):
            m = _search(patterns, subject)
            if m and 'name' in m.groupdict() and m.group('name'):
                match = html.unescape(m.group('name'))
                if not profile.get('name'):
                    profile['name'] = clean_text(match)
                break
        profile['match'] = match

        canonical = canonical_url(text)
        url = page.url
        if canonical and canonical.startswith('https://') and URL_CHARS_RE.match(canonical):
            with contextlib.suppress(ValueError):
                parsed = urllib.parse.urlparse(canonical)
                if under_domains(parsed.hostname, site['domains']) and '@' not in parsed.netloc:
                    url = canonical
        profile['url'] = scrub_url(url)
        return self.sanitise(profile)

    @staticmethod
    def sanitise(profile):
        """Drop empty values and any value that carries an e-mail or IP address."""
        out = {}
        for key, value in profile.items():
            if key in ('url', 'match'):
                out[key] = value
            elif key == 'links':
                out[key] = value
            elif key == 'ranks':
                out[key] = [r[:MAX_FIELD] for r in value if r and not sensitive(r)]
            elif key == 'stats':
                out[key] = {k[:80]: v[:MAX_FIELD] for k, v in value.items() if v and not sensitive(v) and not sensitive(k)}
            elif isinstance(value, str) and value and not sensitive(value):
                out[key] = value[:MAX_FIELD]
        return out

    # ---- events ----

    def handleEvent(self, event):
        if self.errorState:
            return

        name = (event.data or '').strip()
        self.debug(f"Received event, {event.eventType}, from {event.module}")

        if not name or len(name) < int(self.opts.get('min_username_length') or 1) or len(name) > 64:
            return
        if any(c in name for c in '/?#\\<>"\'') or any(ord(c) < 32 or ord(c) == 127 for c in name):
            return
        if not name.strip('.'):
            # "." and ".." are path segments, not names.
            return
        if name.casefold() in self.option_set(self.opts.get('_genericusers', '')):
            self.debug(f"Skipping generic username {name}")
            return

        key = fold_name(name)
        if key in self.results:
            return
        self.results[key] = True

        if not self.prepare():
            self.errorState = True
            return

        if self.lookups >= int(self.opts.get('max_lookups') or 0):
            if 'max_lookups' not in self.warned:
                self.warned.add('max_lookups')
                self.info(f"Reached max_lookups ({self.opts.get('max_lookups')}); not looking up further usernames")
            return
        self.lookups += 1

        for site in self.sites:
            if site['key'] not in self.jars or site['key'] in self.stopped:
                continue
            if self.checkForStop():
                return
            if not self.name_usable(site, name):
                continue
            try:
                profile = self.check_site(site, name)
            except SiteStop as stop:
                self.report_stop(site, stop)
                continue
            except Transient as e:
                count = self.transient.get(site['key'], 0) + 1
                self.transient[site['key']] = count
                self.debug(f"No usable answer from {site['name']} for {name}: {e}")
                if count >= MAX_TRANSIENT:
                    self.report_stop(site, SiteStop('unreachable', f"{count} failed requests in a row, last: {e}"))
                continue
            except Unexpected as e:
                self.warnOnce(f"unexpected-{site['key']}", f"Unexpected answer from {site['name']} for {name}: {e}; "
                              "not treated as 'not found'. The site may have changed; check it with "
                              "test/live/test_live_sfp_forumaccounts.py.")
                count = self.unexpected.get(site['key'], 0) + 1
                self.unexpected[site['key']] = count
                if count >= MAX_UNEXPECTED:
                    self.report_stop(site, SiteStop('unexpected', f"{count} in a row, last: {e}"))
                continue
            self.transient[site['key']] = 0
            self.unexpected[site['key']] = 0
            if profile is None:
                self.debug(f"No member named {name} on {site['name']}")
                continue
            self.report(site, profile, event)

    def report(self, site, profile, event):
        account = SpiderFootEvent("ACCOUNT_EXTERNAL_OWNED",
                                  f"{site['name']} (Category: {site['category']})\n<SFURL>{profile['url']}</SFURL>",
                                  self.__name__, event)
        self.notifyListeners(account)

        if not self.opts.get('emit_details'):
            return

        summary = describe(profile)
        if summary:
            self.notifyListeners(SpiderFootEvent("DESCRIPTION_ABSTRACT", f"{site['name']} profile {profile['name']}: {summary}",
                                                 self.__name__, account))

        # Every account here is found only because its name equals a USERNAME, so it may be someone
        # else's: the sites they link to would be attributed to the target and searched or followed
        # by other modules (sfp_social makes USERNAMEs of them, and sfp_telegram, sfp_youtube and
        # sfp_tool_userscanner give linked profiles their details). The links stay in the raw data.
        if self.opts.get('username_details'):
            for link in profile.get('links', [])[:int(self.opts.get('max_links') or 0)]:
                self.notifyListeners(SpiderFootEvent("LINKED_URL_EXTERNAL", link, self.__name__, account))

        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(raw_record(site, profile), ensure_ascii=False),
                                             self.__name__, account))


def markers_found(site):
    return site.get('markers', {}).get('found')


def markers_found_url(site):
    return site.get('markers', {}).get('found_url')


def describe(profile):
    """One line of the public profile fields."""
    parts = []
    if profile.get('title'):
        parts.append(f"title {profile['title']}")
    if profile.get('ranks'):
        parts.append(f"rank {', '.join(profile['ranks'])}")
    for field, label in (('joined', 'joined'), ('last_active', 'last active'), ('posts', 'posts'),
                         ('threads', 'threads'), ('reputation', 'reputation')):
        if profile.get(field):
            parts.append(f"{label} {profile[field]}")
    return '; '.join(parts)


def raw_record(site, profile):
    """The parsed public fields, for RAW_RIR_DATA."""
    record = {'site': site['name'], 'url': profile['url']}
    for field in FIELDS:
        if profile.get(field):
            record[field] = profile[field]
    for field in ('ranks', 'stats', 'links'):
        if profile.get(field):
            record[field] = profile[field]
    return record

# End of sfp_forumaccounts class
