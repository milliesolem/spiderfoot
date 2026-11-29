#  -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sflib
# Purpose:      Common functions used by SpiderFoot modules.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     26/03/2012
# Copyright:   (c) Steve Micallef 2012
# Licence:     MIT
# -------------------------------------------------------------------------------

import hashlib
import inspect
import io
import json
import logging
import os
import random
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings
from calendar import timegm
from collections import OrderedDict
from copy import deepcopy
from datetime import datetime

import cryptography
import dns.resolver
import idna
import netaddr
import OpenSSL
import requests
import urllib3
from publicsuffixlist import PublicSuffixList
from spiderfoot import SpiderFootHelpers

# For hiding the SSL warnings coming from the requests lib
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # noqa: DUO131

# Request headers that may go along when a request moves to another origin
# (a redirect or a Refresh header to another scheme, host or port, or down
# from https to plain http). Every other header stays with the origin the
# caller gave it for: Authorization, Proxy-Authorization, Cookie and the
# custom headers modules carry keys in (X-Api-Key, X-OTX-API-KEY, Key,
# API-Key, X-Subscription-Token, apikey, ...). Lower case.
SAFE_REDIRECT_HEADERS = frozenset((
    'user-agent', 'accept', 'accept-language', 'accept-encoding', 'accept-charset',
    'content-type', 'content-language', 'content-length', 'transfer-encoding',
    'referer', 'cache-control', 'pragma', 'connection', 'dnt', 'upgrade-insecure-requests',
))


def _splitOrigin(url) -> tuple:
    """Return the (scheme, host, port) origin of an http(s) URL as urllib.parse reads it.

    A non-ASCII host is IDNA-encoded as requests encodes it.

    Args:
        url (str): URL

    Returns:
        tuple: (scheme, host, port) with the default port filled in, or None
    """
    try:
        parts = urllib.parse.urlsplit(url or '')
        port = parts.port
        scheme = parts.scheme.lower()
        host = parts.hostname
        if host and not host.isascii():
            host = idna.encode(host, uts46=True).decode('ascii')
    except (TypeError, ValueError):  # idna.IDNAError is a ValueError
        return None
    if scheme not in ('http', 'https') or not host:
        return None
    return (scheme, host, port or (443 if scheme == 'https' else 80))


def _preparedUrl(url) -> str:
    """Return a URL as requests sends it (PreparedRequest.prepare_url), or None.

    Args:
        url (str): URL

    Returns:
        str: prepared URL, or None when requests would refuse it
    """
    try:
        prepared = requests.models.PreparedRequest()
        prepared.prepare_url(url, None)
    except (requests.exceptions.RequestException, ValueError, TypeError):
        return None
    return prepared.url


def _urlOrigin(url) -> tuple:
    """Return the (scheme, host, port) origin of an http(s) URL, or None when it is ambiguous.

    urllib.parse and requests (urllib3) do not split every URL the same
    way: for "https://evil.example\\@api.example.com/" urllib.parse names
    api.example.com while requests connects to evil.example. The origin is
    therefore read both from the URL as written and from the URL as
    requests prepares and sends it; when the two disagree there is no
    origin (None), so the URL is never the same origin as anything.

    Args:
        url (str): URL

    Returns:
        tuple: (scheme, host, port) with the default port filled in, or None
    """
    if not isinstance(url, str):
        return None
    written = _splitOrigin(url)
    if written is None or written != _splitOrigin(_preparedUrl(url)):
        return None
    return written


def _sameOrigin(fromUrl, toUrl) -> bool:
    """Whether credentials sent to fromUrl may also be sent to toUrl.

    True for the same scheme, host and port, and for the upgrade from http
    to https on the same host with the default ports, which requests also
    allows for Authorization. Never true for a drop from https to http.

    Args:
        fromUrl (str): URL the credentials were sent to
        toUrl (str): URL the request moves to

    Returns:
        bool: same origin
    """
    a, b = _urlOrigin(fromUrl), _urlOrigin(toUrl)
    if a is None or b is None:
        return False
    if a == b:
        return True
    return a == ('http', b[1], 80) and b == ('https', a[1], 443)


class RedirectSafeSession(requests.Session):
    """A requests session that keeps the caller's credentials on their origin across redirects.

    requests drops Authorization when a redirect changes the host, scheme or
    port, but sends every other header to the new location again, as well as
    cookies given without a domain (a dict passed as cookies=) and, on a 307
    or 308, the request body. On a redirect to another origin (see
    _sameOrigin; a drop from https to http always counts) this session:

    * drops every header outside SAFE_REDIRECT_HEADERS, not only Authorization;
    * drops the cookies that carry no domain. Cookies from a CookieJar keep
      the domain, path and Secure scope they were made with;
    * does not follow a 307 or 308 that would send the request body again;
      the redirect response itself is the answer.

    What is dropped stays dropped for the rest of the redirect chain.
    """

    def get_redirect_target(self, resp):
        """Return the redirect URL of a response, or None to stop following.

        Args:
            resp (requests.Response): response

        Returns:
            str: redirect target, or None
        """
        target = super().get_redirect_target(resp)
        req = getattr(resp, 'request', None)
        if (target and resp.status_code in (307, 308) and req is not None and req.body
                and not _sameOrigin(req.url, self._nextUrl(resp.url, target))):
            return None
        return target

    @staticmethod
    def _nextUrl(respUrl, target) -> str:
        """Return the URL requests' resolve_redirects goes to for a Location, or None.

        Args:
            respUrl (str): URL of the redirect response
            target (str): its Location

        Returns:
            str: next URL
        """
        try:
            url = target
            if url.startswith('//'):
                url = f"{urllib.parse.urlparse(respUrl).scheme}:{url}"
            parsed = urllib.parse.urlparse(url)
            url = parsed.geturl()
            if not parsed.netloc:
                return urllib.parse.urljoin(respUrl, requests.utils.requote_uri(url))
            return requests.utils.requote_uri(url)
        except (ValueError, TypeError, requests.exceptions.RequestException):
            return None

    def rebuild_auth(self, prepared_request, response) -> None:
        """Drop the caller's credentials from a redirect to another origin.

        Args:
            prepared_request (requests.PreparedRequest): the next request
            response (requests.Response): the redirect response
        """
        if not _sameOrigin(response.request.url, prepared_request.url):
            headers = prepared_request.headers
            for name in list(headers.keys()):
                lname = name.lower()
                # requests rebuilds Cookie from the cookie jar on every hop and
                # Proxy-Authorization from the proxy URL, never from the caller
                if lname in SAFE_REDIRECT_HEADERS or lname in ('cookie', 'proxy-authorization'):
                    continue
                del headers[name]

            jar = getattr(prepared_request, '_cookies', None)
            if jar is not None:
                unscoped = [c for c in jar if not c.domain]
                if unscoped:
                    for c in unscoped:
                        jar.clear(c.domain, c.path, c.name)
                    headers.pop('Cookie', None)
                    prepared_request.prepare_cookies(jar)

        super().rebuild_auth(prepared_request, response)


class SpiderFoot:
    """SpiderFoot

    Attributes:
        dbh (SpiderFootDb): database handle
        scanId (str): scan ID this instance of SpiderFoot is being used in
        socksProxy (str): SOCKS proxy
        opts (dict): configuration options
    """
    _dbh = None
    _scanId = None
    _socksProxy = None
    opts = dict()

    def __init__(self, options: dict) -> None:
        """Initialize SpiderFoot object.

        Args:
            options (dict): dictionary of configuration options.

        Raises:
            TypeError: options argument was invalid type
        """
        if not isinstance(options, dict):
            raise TypeError(f"options is {type(options)}; expected dict()")

        self.opts = deepcopy(options)
        self.log = logging.getLogger(f"spiderfoot.{__name__}")

        # This is ugly but we don't want any fetches to fail - we expect
        # to encounter unverified SSL certs!
        ssl._create_default_https_context = ssl._create_unverified_context  # noqa: DUO122

        if self.opts.get('_dnsserver', "") != "":
            res = dns.resolver.Resolver()
            res.nameservers = [self.opts['_dnsserver']]
            dns.resolver.override_system_resolver(res)

    @property
    def dbh(self):
        """Database handle

        Returns:
            SpiderFootDb: database handle
        """
        return self._dbh

    @property
    def scanId(self) -> str:
        """Scan instance ID

        Returns:
            str: scan instance ID
        """
        return self._scanId

    @property
    def socksProxy(self) -> str:
        """SOCKS proxy

        Returns:
            str: socks proxy
        """
        return self._socksProxy

    @dbh.setter
    def dbh(self, dbh):
        """Called usually some time after instantiation
        to set up a database handle and scan ID, used
        for logging events to the database about a scan.

        Args:
            dbh (SpiderFootDb): database handle
        """
        self._dbh = dbh

    @scanId.setter
    def scanId(self, scanId: str) -> str:
        """Set the scan ID this instance of SpiderFoot is being used in.

        Args:
            scanId (str): scan instance ID
        """
        self._scanId = scanId

    @socksProxy.setter
    def socksProxy(self, socksProxy: str) -> str:
        """SOCKS proxy

        Bit of a hack to support SOCKS because of the loading order of
        modules. sfscan will call this to update the socket reference
        to the SOCKS one.

        Args:
            socksProxy (str): SOCKS proxy
        """
        self._socksProxy = socksProxy

    def optValueToData(self, val: str) -> str:
        """Supplied an option value, return the data based on what the
        value is. If val is a URL, you'll get back the fetched content,
        if val is a file path it will be loaded and get back the contents,
        and if a string it will simply be returned back.

        Args:
            val (str): option name

        Returns:
            str: option data
        """
        if not isinstance(val, str):
            self.error(f"Invalid option value {val}")
            return None

        if val.startswith('@'):
            fname = val[1:]
            self.info(f"Loading configuration data from: {fname}")

            try:
                with open(fname, "r") as f:
                    return f.read()
            except Exception as e:
                self.error(f"Unable to open option file, {fname}: {e}")
                return None

        if val.lower().startswith('http://') or val.lower().startswith('https://'):
            try:
                self.info(f"Downloading configuration data from: {val}")
                session = self.getSession()
                res = session.get(val)

                return res.content.decode('utf-8')
            except BaseException as e:
                self.error(f"Unable to open option URL, {val}: {e}")
                return None

        return val

    def error(self, message: str, exc_info: bool = False) -> None:
        """Print and log an error message

        Args:
            message (str): error message
            exc_info (bool): also log the current exception's traceback
        """
        if not self.opts.get('__logging', True):
            return

        self.log.error(message, exc_info=exc_info, extra={'scanId': self._scanId})

    def fatal(self, error: str) -> None:
        """Print an error message and stacktrace then exit.

        Args:
            error (str): error message
        """
        self.log.critical(error, extra={'scanId': self._scanId})

        print(str(inspect.stack()))

        sys.exit(-1)

    def status(self, message: str) -> None:
        """Log and print a status message.

        Args:
            message (str): status message
        """
        if not self.opts.get('__logging', True):
            return

        self.log.info(message, extra={'scanId': self._scanId})

    def info(self, message: str) -> None:
        """Log and print an info message.

        Args:
            message (str): info message
        """
        if not self.opts.get('__logging', True):
            return

        self.log.info(f"{message}", extra={'scanId': self._scanId})

    def debug(self, message: str, exc_info: bool = False) -> None:
        """Log and print a debug message.

        Args:
            message (str): debug message
            exc_info (bool): also log the current exception's traceback
        """
        if not self.opts.get('_debug', False):
            return
        if not self.opts.get('__logging', True):
            return

        self.log.debug(f"{message}", exc_info=exc_info, extra={'scanId': self._scanId})

    def hashstring(self, string: str) -> str:
        """Returns a SHA256 hash of the specified input.

        Args:
            string (str): data to be hashed

        Returns:
            str: SHA256 hash
        """
        s = string
        if type(string) in [list, dict]:
            s = str(string)
        return hashlib.sha256(s.encode('raw_unicode_escape')).hexdigest()

    def cachePut(self, label: str, data: str) -> None:
        """Store data to the cache.

        Args:
            label (str): Name of the cached data to be used when retrieving the cached data.
            data (str): Data to cache
        """
        pathLabel = hashlib.sha224(label.encode('utf-8')).hexdigest()
        cacheFile = SpiderFootHelpers.cachePath() + "/" + pathLabel
        with io.open(cacheFile, "w", encoding="utf-8", errors="ignore") as fp:
            if isinstance(data, list):
                for line in data:
                    if isinstance(line, str):
                        fp.write(line)
                        fp.write("\n")
                    else:
                        fp.write(line.decode('utf-8') + '\n')
            elif isinstance(data, bytes):
                fp.write(data.decode('utf-8'))
            else:
                fp.write(data)

    def cacheGet(self, label: str, timeoutHrs: int) -> str:
        """Retreive data from the cache.

        Args:
            label (str): Name of the cached data to retrieve
            timeoutHrs (int): Age of the cached data (in hours)
                              for which the data is considered to be too old and ignored.

        Returns:
            str: cached data
        """
        if not label:
            return None

        pathLabel = hashlib.sha224(label.encode('utf-8')).hexdigest()
        cacheFile = SpiderFootHelpers.cachePath() + "/" + pathLabel
        try:
            cache_stat = os.stat(cacheFile)
        except OSError:
            return None

        if cache_stat.st_size == 0:
            return None

        if cache_stat.st_mtime > time.time() - timeoutHrs * 3600 or timeoutHrs == 0:
            with open(cacheFile, "r", encoding='utf-8') as fp:
                return fp.read()

        return None

    def configSerialize(self, opts: dict, filterSystem: bool = True):
        """Convert a Python dictionary to something storable in the database.

        Args:
            opts (dict): Dictionary of SpiderFoot configuration options
            filterSystem (bool): TBD

        Returns:
            dict: config options

        Raises:
            TypeError: arg type was invalid
        """
        if not isinstance(opts, dict):
            raise TypeError(f"opts is {type(opts)}; expected dict()")

        storeopts = dict()

        if not opts:
            return storeopts

        for opt in list(opts.keys()):
            # Filter out system temporary variables like GUID and others
            if opt.startswith('__') and filterSystem:
                continue

            if isinstance(opts[opt], (int, str)):
                storeopts[opt] = opts[opt]

            if isinstance(opts[opt], bool):
                if opts[opt]:
                    storeopts[opt] = 1
                else:
                    storeopts[opt] = 0
            if isinstance(opts[opt], list):
                storeopts[opt] = ','.join(opts[opt])

        if '__modules__' not in opts:
            return storeopts

        if not isinstance(opts['__modules__'], dict):
            raise TypeError(f"opts['__modules__'] is {type(opts['__modules__'])}; expected dict()")

        for mod in opts['__modules__']:
            for opt in opts['__modules__'][mod]['opts']:
                if opt.startswith('_') and filterSystem:
                    continue

                mod_opt = f"{mod}:{opt}"
                mod_opt_val = opts['__modules__'][mod]['opts'][opt]

                if isinstance(mod_opt_val, (int, str)):
                    storeopts[mod_opt] = mod_opt_val

                if isinstance(mod_opt_val, bool):
                    if mod_opt_val:
                        storeopts[mod_opt] = 1
                    else:
                        storeopts[mod_opt] = 0
                if isinstance(mod_opt_val, list):
                    storeopts[mod_opt] = ','.join(str(x) for x in mod_opt_val)

        return storeopts

    def configUnserialize(self, opts: dict, referencePoint: dict, filterSystem: bool = True):
        """Take strings, etc. from the database or UI and convert them
        to a dictionary for Python to process.

        Args:
            opts (dict): SpiderFoot configuration options
            referencePoint (dict): needed to know the actual types the options are supposed to be.
            filterSystem (bool): Ignore global "system" configuration options

        Returns:
            dict: TBD

        Raises:
            TypeError: arg type was invalid
        """

        if not isinstance(opts, dict):
            raise TypeError(f"opts is {type(opts)}; expected dict()")
        if not isinstance(referencePoint, dict):
            raise TypeError(f"referencePoint is {type(referencePoint)}; expected dict()")

        returnOpts = referencePoint

        # Global options
        for opt in list(referencePoint.keys()):
            if opt.startswith('__') and filterSystem:
                # Leave out system variables
                continue

            if opt not in opts:
                continue

            if isinstance(referencePoint[opt], bool):
                if opts[opt] == "1":
                    returnOpts[opt] = True
                else:
                    returnOpts[opt] = False
                continue

            if isinstance(referencePoint[opt], str):
                returnOpts[opt] = str(opts[opt])
                continue

            if isinstance(referencePoint[opt], int):
                returnOpts[opt] = int(opts[opt])
                continue

            if isinstance(referencePoint[opt], list):
                if isinstance(referencePoint[opt][0], int):
                    returnOpts[opt] = list()
                    for x in str(opts[opt]).split(","):
                        returnOpts[opt].append(int(x))
                else:
                    returnOpts[opt] = str(opts[opt]).split(",")

        if '__modules__' not in referencePoint:
            return returnOpts

        if not isinstance(referencePoint['__modules__'], dict):
            raise TypeError(f"referencePoint['__modules__'] is {type(referencePoint['__modules__'])}; expected dict()")

        # Module options
        # A lot of mess to handle typing..
        for modName in referencePoint['__modules__']:
            for opt in referencePoint['__modules__'][modName]['opts']:
                if opt.startswith('_') and filterSystem:
                    continue

                if modName + ":" + opt in opts:
                    ref_mod = referencePoint['__modules__'][modName]['opts'][opt]
                    if isinstance(ref_mod, bool):
                        if opts[modName + ":" + opt] == "1":
                            returnOpts['__modules__'][modName]['opts'][opt] = True
                        else:
                            returnOpts['__modules__'][modName]['opts'][opt] = False
                        continue

                    if isinstance(ref_mod, str):
                        returnOpts['__modules__'][modName]['opts'][opt] = str(opts[modName + ":" + opt])
                        continue

                    if isinstance(ref_mod, int):
                        returnOpts['__modules__'][modName]['opts'][opt] = int(opts[modName + ":" + opt])
                        continue

                    if isinstance(ref_mod, list):
                        if isinstance(ref_mod[0], int):
                            returnOpts['__modules__'][modName]['opts'][opt] = list()
                            for x in str(opts[modName + ":" + opt]).split(","):
                                returnOpts['__modules__'][modName]['opts'][opt].append(int(x))
                        else:
                            returnOpts['__modules__'][modName]['opts'][opt] = str(opts[modName + ":" + opt]).split(",")

        return returnOpts

    def modulesProducing(self, events: list) -> list:
        """Return an array of modules that produce the list of types supplied.

        Args:
            events (list): list of event types

        Returns:
            list: list of modules
        """
        modlist = list()

        if not events:
            return modlist

        loaded_modules = self.opts.get('__modules__')

        if not loaded_modules:
            return modlist

        for mod in list(loaded_modules.keys()):
            provides = loaded_modules[mod].get('provides')

            if not provides:
                continue

            if "*" in events:
                modlist.append(mod)

            for evtype in provides:
                if evtype in events:
                    modlist.append(mod)

        return list(set(modlist))

    def modulesConsuming(self, events: list) -> list:
        """Return an array of modules that consume the list of types supplied.

        Args:
            events (list): list of event types

        Returns:
            list: list of modules
        """
        modlist = list()

        if not events:
            return modlist

        loaded_modules = self.opts.get('__modules__')

        if not loaded_modules:
            return modlist

        for mod in list(loaded_modules.keys()):
            consumes = loaded_modules[mod].get('consumes')

            if not consumes:
                continue

            if "*" in consumes:
                modlist.append(mod)
                continue

            for evtype in consumes:
                if evtype in events:
                    modlist.append(mod)

        return list(set(modlist))

    def eventsFromModules(self, modules: list) -> list:
        """Return an array of types that are produced by the list of modules supplied.

        Args:
            modules (list): list of modules

        Returns:
            list: list of types
        """
        evtlist = list()

        if not modules:
            return evtlist

        loaded_modules = self.opts.get('__modules__')

        if not loaded_modules:
            return evtlist

        for mod in modules:
            if mod in list(loaded_modules.keys()):
                provides = loaded_modules[mod].get('provides')
                if provides:
                    for evt in provides:
                        evtlist.append(evt)

        return evtlist

    def eventsToModules(self, modules: list) -> list:
        """Return an array of types that are consumed by the list of modules supplied.

        Args:
            modules (list): list of modules

        Returns:
            list: list of types
        """
        evtlist = list()

        if not modules:
            return evtlist

        loaded_modules = self.opts.get('__modules__')

        if not loaded_modules:
            return evtlist

        for mod in modules:
            if mod in list(loaded_modules.keys()):
                consumes = loaded_modules[mod].get('consumes')
                if consumes:
                    for evt in consumes:
                        evtlist.append(evt)

        return evtlist

    def urlFQDN(self, url: str) -> str:
        """Extract the FQDN from a URL.

        Args:
            url (str): URL

        Returns:
            str: FQDN
        """
        if not url:
            self.error(f"Invalid URL: {url}")
            return None

        baseurl = SpiderFootHelpers.urlBaseUrl(url)
        if '://' in baseurl:
            count = 2
        else:
            count = 0

        # http://abc.com will split to ['http:', '', 'abc.com']
        return baseurl.split('/')[count].lower()

    def domainKeyword(self, domain: str, tldList: list) -> str:
        """Extract the keyword (the domain without the TLD or any subdomains) from a domain.

        Args:
            domain (str): The domain to check.
            tldList (list): The list of TLDs based on the Mozilla public list.

        Returns:
            str: The keyword
        """
        if not domain:
            self.error(f"Invalid domain: {domain}")
            return None

        # Strip off the TLD
        dom = self.hostDomain(domain.lower(), tldList)
        if not dom:
            return None

        tld = '.'.join(dom.split('.')[1:])
        ret = domain.lower().replace('.' + tld, '')

        # If the user supplied a domain with a sub-domain, return the second part
        if '.' in ret:
            return ret.split('.')[-1]

        return ret

    def domainKeywords(self, domainList: list, tldList: list) -> set:
        """Extract the keywords (the domains without the TLD or any subdomains) from a list of domains.

        Args:
            domainList (list): The list of domains to check.
            tldList (list): The list of TLDs based on the Mozilla public list.

        Returns:
            set: List of keywords
        """
        if not domainList:
            self.error(f"Invalid domain list: {domainList}")
            return set()

        keywords = list()
        for domain in domainList:
            keywords.append(self.domainKeyword(domain, tldList))

        self.debug(f"Keywords: {keywords}")
        return set([k for k in keywords if k])

    def hostDomain(self, hostname: str, tldList: list) -> str:
        """Obtain the domain name for a supplied hostname.

        Args:
            hostname (str): The hostname to check.
            tldList (list): The list of TLDs based on the Mozilla public list.

        Returns:
            str: The domain name.
        """
        if not tldList:
            return None
        if not hostname:
            return None

        ps = self._publicSuffixList(tldList, accept_unknown=True)
        return ps.privatesuffix(hostname)

    # Parsed PublicSuffixList objects. Parsing the Mozilla list (about 17k
    # lines) takes far longer than a lookup, and validHost() runs for every
    # host or address a module checks.
    #
    # _pslCache maps the list's content (the str, or a tuple of its lines) to
    # the parsed object. The scanner gives every module its own deep copy of
    # the '_internettlds' lines, so _pslByObject also maps each list object
    # (by id, holding a reference so the id cannot be reused) to its parse:
    # a module's later calls then skip even building the content key.
    _pslCache = OrderedDict()
    _pslCacheSize = 4
    _pslByObject = OrderedDict()
    _pslByObjectSize = 256
    _pslCacheLock = threading.Lock()

    @classmethod
    def _publicSuffixList(cls, tldList, accept_unknown: bool) -> PublicSuffixList:
        """Return a parsed PublicSuffixList for tldList, reusing an earlier parse.

        A str, list or tuple source is cached by content. Anything else, such
        as a file object or a generator, is parsed every time.

        Args:
            tldList: the list of TLDs based on the Mozilla public list
            accept_unknown (bool): treat an unlisted TLD as a public suffix

        Returns:
            PublicSuffixList: parsed list (ICANN section only)
        """
        if isinstance(tldList, str):
            content = tldList
            objectKey = None
        elif isinstance(tldList, (list, tuple)):
            objectKey = (id(tldList), accept_unknown)
            with cls._pslCacheLock:
                entry = cls._pslByObject.get(objectKey)
                if entry is not None and entry[0] is tldList and entry[1] == len(tldList):
                    cls._pslByObject.move_to_end(objectKey)
                    return entry[2]
            content = tuple(tldList)
        else:
            return PublicSuffixList(tldList, only_icann=True, accept_unknown=accept_unknown)

        contentKey = (content, accept_unknown)
        with cls._pslCacheLock:
            psl = cls._pslCache.get(contentKey)
            if psl is not None:
                cls._pslCache.move_to_end(contentKey)

        if psl is None:
            psl = PublicSuffixList(tldList, only_icann=True, accept_unknown=accept_unknown)
            with cls._pslCacheLock:
                cls._pslCache[contentKey] = psl
                while len(cls._pslCache) > cls._pslCacheSize:
                    cls._pslCache.popitem(last=False)

        if objectKey is not None:
            with cls._pslCacheLock:
                cls._pslByObject[objectKey] = (tldList, len(tldList), psl)
                cls._pslByObject.move_to_end(objectKey)
                while len(cls._pslByObject) > cls._pslByObjectSize:
                    cls._pslByObject.popitem(last=False)

        return psl

    def validHost(self, hostname: str, tldList: str) -> bool:
        """Check if the provided string is a valid hostname with a valid public suffix TLD.

        Args:
            hostname (str): The hostname to check.
            tldList (str): The list of TLDs based on the Mozilla public list.

        Returns:
            bool
        """
        if not tldList:
            return False
        if not hostname:
            return False

        if "." not in hostname:
            return False

        if not re.match(r"^[a-z0-9-\.]*$", hostname, re.IGNORECASE):
            return False

        ps = self._publicSuffixList(tldList, accept_unknown=False)
        sfx = ps.privatesuffix(hostname)
        return sfx is not None

    def isDomain(self, hostname: str, tldList: list) -> bool:
        """Check if the provided hostname string is a valid domain name.

        Given a possible hostname, check if it's a domain name
        By checking whether it rests atop a valid TLD.
        e.g. www.example.com = False because tld of hostname is com,
        and www.example has a . in it.

        Args:
            hostname (str): The hostname to check.
            tldList (list): The list of TLDs based on the Mozilla public list.

        Returns:
            bool
        """
        if not tldList:
            return False
        if not hostname:
            return False

        ps = self._publicSuffixList(tldList, accept_unknown=False)
        sfx = ps.privatesuffix(hostname)
        return sfx == hostname

    @staticmethod
    def _addressString(address) -> str:
        """Return address as a str for the validators, or None if it cannot be one.

        Args:
            address: str or netaddr.IPAddress

        Returns:
            str: the address text, or None
        """
        if isinstance(address, netaddr.IPAddress):
            return str(address)
        if not isinstance(address, str):
            return None
        return address

    def validIP(self, address: str) -> bool:
        """Check if the provided string is a valid IPv4 address.

        Only the full dotted-quad form is accepted (inet_pton rules). The
        inet_aton shorthands netaddr allows by default, such as '127.1',
        '0x7f.0.0.1', '10' or a leading-zero octet, are refused, and so is
        anything after the address: '192.0.2.10 -iL /etc/passwd' is not an
        address, which matters to modules that pass the value to a tool.

        Args:
            address (str): The IPv4 address to check.

        Returns:
            bool
        """
        address = self._addressString(address)
        if not address:
            return False
        try:
            return netaddr.valid_ipv4(address, flags=netaddr.INET_PTON)
        except Exception:
            return False

    def validIP6(self, address: str) -> bool:
        """Check if the provided string is a valid IPv6 address.

        Args:
            address (str): The IPv6 address to check.

        Returns:
            bool: string is a valid IPv6 address
        """
        address = self._addressString(address)
        if not address:
            return False
        # inet_pton already refuses surrounding text; this also keeps
        # whitespace such as a trailing newline from ever being accepted.
        if address != address.strip() or any(c.isspace() for c in address):
            return False
        try:
            return netaddr.valid_ipv6(address)
        except Exception:
            return False

    def validIpNetwork(self, cidr: str) -> bool:
        """Check if the provided string is a valid CIDR netblock.

        The network part must be a full IPv4 or IPv6 address (validIP or
        validIP6, so '10/8' is refused) and the prefix length a plain
        decimal number within range for that address family.

        Args:
            cidr (str): The netblock to check.

        Returns:
            bool: string is a valid CIDR netblock
        """
        if not isinstance(cidr, str):
            return False

        if cidr.count('/') != 1:
            return False

        address, prefix = cidr.split('/')

        if not re.fullmatch(r'0|[1-9][0-9]{0,2}', prefix):
            return False

        if self.validIP(address):
            maxPrefix = 32
        elif self.validIP6(address):
            maxPrefix = 128
        else:
            return False

        if int(prefix) > maxPrefix:
            return False

        try:
            return netaddr.IPNetwork(cidr).size > 0
        except Exception:
            return False

    def isPublicIpAddress(self, ip: str) -> bool:
        """Check if an IP address is public.

        Args:
            ip (str): IP address

        Returns:
            bool: IP address is public
        """
        if not isinstance(ip, (str, netaddr.IPAddress)):
            return False
        if not self.validIP(ip) and not self.validIP6(ip):
            return False

        if not netaddr.IPAddress(ip).is_unicast():
            return False

        if netaddr.IPAddress(ip).is_loopback():
            return False
        if netaddr.IPAddress(ip).is_reserved():
            return False
        if netaddr.IPAddress(ip).is_multicast():
            return False
        if netaddr.IPAddress(ip).is_private():
            return False
        return True

    def normalizeDNS(self, res: list) -> list:
        """Clean DNS results to be a simple list

        Args:
            res (list): List of DNS names

        Returns:
            list: list of domains
        """
        ret = list()

        if not res:
            return ret

        for addr in res:
            if isinstance(addr, list):
                for host in addr:
                    host = str(host).rstrip(".")
                    if host:
                        ret.append(host)
            else:
                host = str(addr).rstrip(".")
                if host:
                    ret.append(host)
        return ret

    # Stands in for the queried name in resolveHost/resolveHost6 log lines when
    # quiet=True, e.g. for keyed DNSBL zones whose query names carry the key.
    _QUIET_HOST = "<query name withheld>"

    def resolveHost(self, host: str, quiet: bool = False) -> list:
        """Return a normalised IPv4 resolution of a hostname.

        Only the addresses are returned: gethostbyname_ex() also reports the
        canonical name and aliases, which are not addresses.

        Args:
            host (str): host to resolve
            quiet (bool): leave the queried name out of log lines. Use it for
                names that carry a secret, such as keyed DNSBL queries
                ('<ip>.<key>.zone').

        Returns:
            list: IPv4 addresses
        """
        name = self._QUIET_HOST if quiet else host

        if not host:
            self.error(f"Unable to resolve host: {name} (Invalid host)")
            return list()

        try:
            addrs = [a for a in socket.gethostbyname_ex(host)[2] if self.validIP(a)]
        except BaseException as e:
            self.debug(f"Unable to resolve host: {name} ({e})")
            return list()

        if not addrs:
            self.debug(f"Unable to resolve host: {name}")
            return list()

        addrs = list(dict.fromkeys(addrs))
        self.debug(f"Resolved {name} to IPv4: {addrs}")

        return addrs

    def resolveIP(self, ipaddr: str) -> list:
        """Return a normalised resolution of an IPv4 or IPv6 address.

        Only host names are returned: gethostbyaddr() also reports the
        queried address itself, which is not a name.

        Args:
            ipaddr (str): IP address to reverse resolve

        Returns:
            list: list of domain names
        """

        if not self.validIP(ipaddr) and not self.validIP6(ipaddr):
            self.error(f"Unable to reverse resolve {ipaddr} (Invalid IP address)")
            return list()

        self.debug(f"Performing reverse resolve of {ipaddr}")

        try:
            hostname, aliases, _ = socket.gethostbyaddr(ipaddr)
        except BaseException as e:
            self.debug(f"Unable to reverse resolve IP address: {ipaddr} ({e})")
            return list()

        addrs = [n for n in self.normalizeDNS([hostname] + list(aliases or []))
                 if not self.validIP(n) and not self.validIP6(n)]

        if not addrs:
            self.debug(f"Unable to reverse resolve IP address: {ipaddr}")
            return list()

        addrs = list(dict.fromkeys(addrs))
        self.debug(f"Reverse resolved {ipaddr} to: {addrs}")

        return addrs

    def resolveHost6(self, hostname: str, quiet: bool = False) -> list:
        """Return a normalised IPv6 resolution of a hostname.

        Args:
            hostname (str): hostname to resolve
            quiet (bool): leave the queried name out of log lines (see resolveHost)

        Returns:
            list: IPv6 addresses
        """
        name = self._QUIET_HOST if quiet else hostname

        if not hostname:
            self.error(f"Unable to resolve host: {name} (Invalid host)")
            return list()

        addrs = list()
        try:
            for res in socket.getaddrinfo(hostname, None, socket.AF_INET6):
                # Link-local answers carry a zone ('fe80::1%eth0'), which is
                # not part of the address.
                addr = str(res[4][0]).split('%', 1)[0]
                if self.validIP6(addr) and addr not in addrs:
                    addrs.append(addr)
        except BaseException as e:
            self.debug(f"Unable to resolve host: {name} ({e})")
            return list()

        if not addrs:
            self.debug(f"Unable to resolve host: {name}")
            return addrs

        self.debug(f"Resolved {name} to IPv6: {addrs}")

        return addrs

    def validateIP(self, host: str, ip: str) -> bool:
        """Verify a host resolves to a given IP.

        Args:
            host (str): host
            ip (str): IP address

        Returns:
            bool: host resolves to the given IP address
        """
        if not host:
            self.error(f"Unable to resolve host: {host} (Invalid host)")
            return False

        if self.validIP(ip):
            addrs = self.resolveHost(host)
        elif self.validIP6(ip):
            addrs = self.resolveHost6(host)
        else:
            self.error(f"Unable to verify hostname {host} resolves to {ip} (Invalid IP address)")
            return False

        if not addrs:
            return False

        return any(str(addr) == ip for addr in addrs)

    def safeSocket(self, host: str, port: int, timeout: int) -> 'ssl.SSLSocket':
        """Create a safe socket that's using SOCKS/TOR if it was enabled.

        Args:
            host (str): host
            port (int): port
            timeout (int): timeout

        Returns:
            sock
        """
        sock = socket.create_connection((host, int(port)), int(timeout))
        sock.settimeout(int(timeout))
        return sock

    def safeSSLSocket(self, host: str, port: int, timeout: int) -> 'ssl.SSLSocket':
        """Create a safe SSL connection that's using SOCKs/TOR if it was enabled.

        Args:
            host (str): host
            port (int): port
            timeout (int): timeout

        Returns:
            sock
        """
        # ssl.wrap_socket() was removed in Python 3.12. Certificates are
        # collected, not trusted, so verification is off, as it was before.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # noqa: DUO122

        # SNI carries host names only, never IP addresses (RFC 6066 3)
        if self.validIP(host) or self.validIP6(host):
            server_hostname = None
        else:
            server_hostname = host

        s = self.safeSocket(host, port, timeout)
        try:
            return ctx.wrap_socket(s, server_hostname=server_hostname)
        except BaseException:
            s.close()
            raise

    def parseCert(self, rawcert: str, fqdn: str = None, expiringdays: int = 30) -> dict:
        """Parse a PEM-format SSL certificate.

        Args:
            rawcert (str): PEM-format SSL certificate
            fqdn (str): expected FQDN for certificate
            expiringdays (int): The certificate will be considered as "expiring" if within this number of days of expiry.

        Returns:
            dict: certificate details
        """
        if not rawcert:
            self.error(f"Invalid certificate: {rawcert}")
            return None

        ret = dict()
        if '\r' in rawcert:
            rawcert = rawcert.replace('\r', '')
        if isinstance(rawcert, str):
            rawcert = rawcert.encode('utf-8')

        from cryptography.hazmat.backends.openssl import backend
        cert = cryptography.x509.load_pem_x509_certificate(rawcert, backend)
        sslcert = OpenSSL.crypto.load_certificate(OpenSSL.crypto.FILETYPE_PEM, rawcert)
        sslcert_dump = OpenSSL.crypto.dump_certificate(OpenSSL.crypto.FILETYPE_TEXT, sslcert)

        ret['text'] = sslcert_dump.decode('utf-8', errors='replace')
        # RFC 4514 strings ('CN=example.com,O=Example,C=US'); str() of a
        # cryptography Name gives the repr '<Name(C=US,O=Example,CN=...)>'.
        ret['issuer'] = cert.issuer.rfc4514_string()
        ret['altnames'] = list()
        ret['expired'] = False
        ret['expiring'] = False
        ret['mismatch'] = False
        ret['certerror'] = False
        ret['issued'] = cert.subject.rfc4514_string()

        # Expiry info
        try:
            notafter = datetime.strptime(sslcert.get_notAfter().decode('utf-8'), "%Y%m%d%H%M%SZ")
            # notAfter is UTC; strftime("%s") would read it as local time
            ret['expiry'] = timegm(notafter.timetuple())
            ret['expirystr'] = notafter.strftime("%Y-%m-%d %H:%M:%S")
            now = int(time.time())
            warnexp = now + (expiringdays * 86400)
            if ret['expiry'] <= warnexp:
                ret['expiring'] = True
            if ret['expiry'] <= now:
                ret['expired'] = True
        except BaseException as e:
            self.error(f"Error processing date in certificate: {e}")
            ret['certerror'] = True
            return ret

        # SANs
        try:
            ext = cert.extensions.get_extension_for_class(cryptography.x509.SubjectAlternativeName)
            for x in ext.value:
                if isinstance(x, cryptography.x509.DNSName):
                    ret['altnames'].append(x.value.lower().encode('raw_unicode_escape').decode("ascii", errors='replace'))
        except BaseException as e:
            self.debug(f"Problem processing certificate: {e}")

        certhosts = list()
        commonNames = list()
        try:
            attrs = cert.subject.get_attributes_for_oid(cryptography.x509.oid.NameOID.COMMON_NAME)
            commonNames = [str(a.value).lower() for a in attrs]

            if len(attrs) == 1:
                name = attrs[0].value.lower()
                # CN often duplicates one of the SANs, don't add it then
                if name not in ret['altnames']:
                    certhosts.append(name)
        except BaseException as e:
            self.debug(f"Problem processing certificate: {e}")

        # Check for mismatch
        if fqdn and ret['issued']:
            fqdn = fqdn.lower()

            try:
                # The subject CN must equal the name: a substring test on the
                # subject would let 'CN=www.example.com.evil.net' match.
                if fqdn in commonNames:
                    certhosts.append(fqdn)

                # Extract subject alternative names
                for host in ret['altnames']:
                    certhosts.append(host.replace("dns:", ""))

                ret['hosts'] = certhosts

                self.debug(f"Checking for {fqdn} in certificate subject")
                fqdn_tld = ".".join(fqdn.split(".")[1:]).lower()

                found = False
                for chost in certhosts:
                    if chost == fqdn:
                        found = True
                    if chost == "*." + fqdn_tld:
                        found = True
                    if chost == fqdn_tld:
                        found = True

                if not found:
                    ret['mismatch'] = True
            except BaseException as e:
                self.error(f"Error processing certificate: {e}")
                ret['certerror'] = True

        return ret

    def getSession(self) -> 'requests.sessions.Session':
        """Return requests session object.

        The session is a RedirectSafeSession: on a redirect to another
        origin it sends none of the caller's credentials.

        Returns:
            requests.sessions.Session: requests session
        """
        session = RedirectSafeSession()
        if self.socksProxy:
            session.proxies = {
                'http': self.socksProxy,
                'https': self.socksProxy,
            }
        return session

    @staticmethod
    def _cookieNames(cookies) -> str:
        """Describe cookies for a log line by name only, never by value.

        Args:
            cookies: cookie string, dict or CookieJar as passed to fetchUrl

        Returns:
            str: comma-separated cookie names, or None
        """
        if not cookies:
            return "None"
        if isinstance(cookies, str):
            names = [c.split('=', 1)[0].strip() for c in cookies.split(';') if c.strip()]
        elif isinstance(cookies, dict):
            names = list(cookies.keys())
        else:
            names = [getattr(c, 'name', '?') for c in cookies]
        return ",".join(names) or "None"

    # Credentials carried in a URL path rather than a query parameter. Each
    # pattern keeps group 1 and replaces the secret segment that follows it.
    _URL_PATH_CREDS = [
        # abuse.ch exports and sample downloads: /v2/files/exports/<Auth-Key>/...
        re.compile(r'(abuse\.ch/v2/files/(?:exports|samples)/(?:misp/)?)[^/?#\s]+', re.IGNORECASE),
        # other abuse.ch v2 paths that start with the key itself
        re.compile(r'(abuse\.ch/v2/)(?!files/)[A-Za-z0-9_-]{24,}(?=[/?#\s]|$)', re.IGNORECASE),
        # Telegram Bot API: /bot<token>/<method> and /file/bot<token>/<path>
        re.compile(r'(api\.telegram\.org/(?:file/)?bot)[^/?#\s]+', re.IGNORECASE),
        # IPQualityScore: /api/json/<type>/<key>/<query>
        re.compile(r'(ipqualityscore\.com/api/(?:json|xml|csv)/[^/?#\s]+/)[^/?#\s]+', re.IGNORECASE),
        # BitcoinWhosWho: /api/<call>/<key>
        re.compile(r'(bitcoinwhoswho\.com/api/[^/?#\s]+/)[^/?#\s]+', re.IGNORECASE),
    ]

    # user:password@ (or token@) in the authority part of a URL. Everything
    # up to the authority's last '@' goes, so an unescaped '@' in a
    # password cannot leave its tail behind.
    _URL_USERINFO = re.compile(r'(\b[a-z][a-z0-9+.-]*://)[^/?#\s]+@', re.IGNORECASE)

    # Credential query parameters. Any name ending in key, token, secret,
    # password, passwd, signature, sessid or sessionid counts, whatever comes
    # before it (apikey, api_key, authkey, licensekey, api_token,
    # client_secret, phpsessid, jsessionid ...), as the original 'key='
    # pattern matched them all. Session IDs in URLs (phpBB sid, session)
    # are credentials too.
    _URL_QUERY_CREDS = re.compile(
        r'(?<![A-Za-z0-9])('
        r'(?:[A-Za-z0-9_.-]*(?:key|token|secret|password|passwd|signature|sessid|sessionid|session_id)'
        r'|pass|user|username|auth|sig|receipt|sid|session|sess)'
        r'=)[^&#\s]+',
        re.IGNORECASE
    )

    # vBulletin's session ID: s=<32 hex digits>. Only that form, so that
    # WordPress searches (?s=words) stay readable.
    _URL_VB_SESSION = re.compile(r'(?<![A-Za-z0-9_.-])(s=)[0-9A-Fa-f]{32}(?![0-9A-Za-z])')

    # Header values are never logged; header names only when they are a
    # plain RFC 9110 token.
    _HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

    @staticmethod
    def _proxyForLog(proxy) -> str:
        """Describe a proxy URL for a log line without its credentials.

        sfscan builds the proxy URL from the _socks4user and _socks5pwd
        options without escaping them, so the password may itself hold
        '@', ':' or '/'. Everything before the last '@' is masked.

        Args:
            proxy (str): proxy URL, e.g. socks5h://user:pass@127.0.0.1:1080

        Returns:
            str: the proxy URL with any credentials masked, or "None"
        """
        if not proxy:
            return "None"

        proxy = str(proxy)
        if '@' not in proxy:
            return proxy

        scheme, sep, _ = proxy.partition('://')
        prefix = f"{scheme}{sep}" if sep else ""
        return f"{prefix}XXX@{proxy.rpartition('@')[2]}"

    def removeUrlCreds(self, url: str) -> str:
        """Remove potentially sensitive strings (such as "key=..." and "password=...") from a string.

        Used to remove potential credentials from URLs prior during logging.
        Besides credential query parameters, this masks session IDs
        (sid, session, phpsessid, jsessionid, vBulletin's s=<32 hex>),
        user:password@ in the authority and the API keys that some services
        take as a path segment (abuse.ch exports, the Telegram Bot API,
        IPQualityScore and BitcoinWhosWho).

        Args:
            url (str): URL

        Returns:
            str: Sanitized URL
        """
        if not url:
            return url

        ret = self._URL_QUERY_CREDS.sub(r'\1XXX', url)
        ret = self._URL_VB_SESSION.sub(r'\1XXX', ret)
        ret = self._URL_USERINFO.sub(r'\1XXX@', ret)
        for pat in self._URL_PATH_CREDS:
            ret = pat.sub(r'\1XXX', ret)

        return ret

    def _scrubUrlInText(self, text: str, url: str) -> str:
        """Replace a URL, its bare path and their percent-encoded forms in text with the scrubbed URL.

        Args:
            text (str): text, such as an exception message
            url (str): URL whose credentials must not appear in text

        Returns:
            str: text
        """
        if not isinstance(url, str):
            return text

        clean = self.removeUrlCreds(url)
        if clean == url:
            return text

        text = text.replace(url, clean)
        try:
            raw = urllib.parse.urlsplit(url)
            scrubbed = urllib.parse.urlsplit(clean)
        except ValueError:
            return text

        rawPath = raw.path + (f"?{raw.query}" if raw.query else "")
        cleanPath = scrubbed.path + (f"?{scrubbed.query}" if scrubbed.query else "")
        pairs = [(rawPath, cleanPath), (raw.path, scrubbed.path)]
        # requests percent-encodes the path before urllib3 quotes it
        # (/bot%EF%BC%91...:<token>/getChat for full-width digits)
        pairs += [(requests.utils.requote_uri(r), requests.utils.requote_uri(c)) for r, c in pairs]

        for rawPart, cleanPart in pairs:
            if rawPart and rawPart != cleanPart:
                text = text.replace(rawPart, cleanPart)

        return text

    def _invalidHeaderText(self, headers: dict = None) -> str:
        """Describe an invalid request header without its value.

        Args:
            headers (dict): the request headers

        Returns:
            str: description naming the offending headers
        """
        bad = []
        for name, value in (headers or {}).items():
            try:
                requests.utils.check_header_validity((name, value))
            except Exception:
                if isinstance(name, str) and self._HEADER_NAME.match(name):
                    bad.append(name)
                else:
                    bad.append("a header with an invalid name")
        which = f" ({', '.join(bad)})" if bad else ""
        return (f"invalid HTTP request header{which}: leading whitespace, a line break or a reserved "
                "character, or not a string; the value is not logged")

    def _fetchErrorText(self, error, url: str, headers: dict = None) -> str:
        """Describe a fetch exception for a log line without the URL's credentials.

        requests/urllib3 errors quote the request path on its own
        ("Max retries exceeded with url: /api/json/ip/<key>/1.2.3.4"), apart
        from the host, so the host-anchored path patterns of removeUrlCreds
        cannot see it. Replace the raw path and query, and the
        percent-encoded form requests sends, with their scrubbed form first.
        The URL of the request that failed (after a redirect) is scrubbed
        the same way. An invalid header is described by name, never by
        value.

        Args:
            error: the exception (or its text)
            url (str): the URL that was being fetched
            headers (dict): the request headers

        Returns:
            str: sanitised error text
        """
        if isinstance(error, requests.exceptions.InvalidHeader):
            return self._invalidHeaderText(headers)

        text = self._scrubUrlInText(str(error), url)

        failed = getattr(getattr(error, 'request', None), 'url', None)
        if isinstance(failed, str) and failed != url:
            text = self._scrubUrlInText(text, failed)

        return self.removeUrlCreds(text)

    def isValidLocalOrLoopbackIp(self, ip: str) -> bool:
        """Check if the specified IPv4 or IPv6 address is a loopback or local network IP address (IPv4 RFC1918 / IPv6 RFC4192 ULA).

        Args:
            ip (str): IPv4 or IPv6 address

        Returns:
            bool: IP address is local or loopback
        """
        if not self.validIP(ip) and not self.validIP6(ip):
            return False

        if netaddr.IPAddress(ip).is_private():
            return True

        if netaddr.IPAddress(ip).is_loopback():
            return True

        return False

    def useProxyForUrl(self, url: str) -> bool:
        """Check if the configured proxy should be used to connect to a specified URL.

        Args:
            url (str): The URL to check

        Returns:
            bool: should the configured proxy be used?

        Todo:
            Allow using TOR only for .onion addresses
        """
        host = self.urlFQDN(url).lower()

        if not self.opts.get('_socks1type'):
            return False

        proxy_host = self.opts.get('_socks2addr')

        if not proxy_host:
            return False

        proxy_port = self.opts.get('_socks3port')

        if not proxy_port:
            return False

        # Never proxy requests to the proxy host
        if host == proxy_host.lower():
            return False

        # Never proxy RFC1918 addresses on the LAN or the local network interface
        if self.validIP(host):
            if netaddr.IPAddress(host).is_private():
                return False
            if netaddr.IPAddress(host).is_loopback():
                return False

        # Never proxy local hostnames
        else:
            neverProxyNames = ['local', 'localhost']
            if host in neverProxyNames:
                return False

            for s in neverProxyNames:
                if host.endswith(s):
                    return False

        return True

    # Refresh header hops fetchUrl follows for one call, after the first request
    _REFRESH_MAX_HOPS = 5

    @staticmethod
    def _refreshTarget(value) -> str:
        """Return the URL a Refresh response header names.

        Parsed as browsers do ("shared declarative refresh steps" in the
        HTML standard): a delay, then optionally ';' or ',', 'url=' (any
        case, spaces allowed) and the URL, which may be quoted.
        "0;url=/x", "5; URL='https://example.com/x'" and "0, /x" all name
        a URL; "30" (reload after 30 s) names none.

        Args:
            value (str): Refresh header value

        Returns:
            str: the URL as written (maybe relative), or None
        """
        if not isinstance(value, str):
            return None

        m = re.match(r'[\t\n\f\r ]*([0-9]*)(\.[0-9.]*)?', value)
        if not m.group(1) and not m.group(2):
            return None

        rest = value[m.end():]
        if rest[:1] and rest[0] not in ';,\t\n\f\r ':
            # "0url=x": no separator after the delay
            return None
        rest = rest.lstrip('\t\n\f\r ')
        if rest[:1] in (';', ','):
            rest = rest[1:].lstrip('\t\n\f\r ')

        m = re.match(r'url[\t\n\f\r ]*=[\t\n\f\r ]*', rest, re.IGNORECASE)
        if m:
            rest = rest[m.end():]

        if rest[:1] in ('"', "'"):
            end = rest.find(rest[0], 1)
            rest = rest[1:end] if end != -1 else rest[1:]

        rest = rest.strip()
        return rest or None

    @staticmethod
    def _safeHeaders(header: dict) -> dict:
        """Return the request headers that may go to another origin.

        Args:
            header (dict): request headers

        Returns:
            dict: the headers named in SAFE_REDIRECT_HEADERS
        """
        return {k: v for k, v in header.items() if str(k).lower() in SAFE_REDIRECT_HEADERS}

    @staticmethod
    def _cookieArg(cookies):
        """Return a fetchUrl cookies argument in a form requests takes.

        A "name=value; name2=value2" string becomes a dict; a dict or a
        CookieJar is used as is.

        Args:
            cookies: cookie string, dict or CookieJar

        Returns:
            dict or CookieJar: cookies, or None
        """
        if not cookies:
            return None
        if isinstance(cookies, str):
            jar = dict()
            for part in cookies.split(';'):
                name, sep, value = part.partition('=')
                if sep and name.strip():
                    jar[name.strip()] = value.strip()
            return jar or None
        return cookies

    @staticmethod
    def _contentLength(headers) -> int:
        """Return the Content-Length a response declares, 0 when it declares none or nonsense.

        Args:
            headers: response headers

        Returns:
            int: content length
        """
        try:
            return max(0, int(headers.get('content-length', 0)))
        except (TypeError, ValueError):
            return 0

    def _logFetch(self, noLog: bool, message: str, exc_info: bool = False, error: bool = False) -> None:
        """Log a fetchUrl line: at debug level with noLog, else info (or error).

        Args:
            noLog (bool): only log at debug level
            message (str): already scrubbed message
            exc_info (bool): include the traceback
            error (bool): log at error level unless noLog
        """
        if noLog:
            self.debug(message, exc_info=exc_info)
        elif error:
            self.error(message, exc_info=exc_info)
        else:
            self.info(message)

    def fetchUrl(
        self,
        url: str,
        cookies: str = None,
        timeout: int = 30,
        useragent: str = "SpiderFoot",
        headers: dict = None,
        noLog: bool = False,
        postData: str = None,
        disableContentEncoding: bool = False,
        sizeLimit: int = None,
        headOnly: bool = False,
        verify: bool = True,
        allow_redirects: bool = True
    ) -> dict:
        """Fetch a URL and return the HTTP response as a dictionary.

        Redirects (30x) and Refresh response headers are followed unless
        allow_redirects is False. The caller's credentials stay on the
        origin (scheme, host and port) they were given for; only the
        upgrade from http to https on the same host keeps them:

        * On a redirect to another origin, or down from https to http,
          every header outside SAFE_REDIRECT_HEADERS is dropped
          (Authorization, Proxy-Authorization, Cookie, X-Api-Key, Key,
          apikey, ...), and so are cookies given as a dict or string. A
          CookieJar's cookies keep the domain, path and Secure scope they
          were made with. A 307/308 that would send a request body to
          another origin is not followed.
        * A Refresh header is followed with a GET, at most
          _REFRESH_MAX_HOPS times, never from https to http, never to
          the URL that sent it and never to a URL whose host
          urllib.parse and requests read differently (see _urlOrigin).
          To the same origin it carries the caller's headers and
          cookies; to another origin only the SAFE_REDIRECT_HEADERS and
          no cookies.
        * The sizeLimit HEAD check of a redirect target follows the same
          rules.

        Args:
            url (str): URL to fetch
            cookies (str): cookies: a dict, a "name=value; ..." string or a CookieJar
            timeout (int): timeout
            useragent (str): user agent header
            headers (dict): headers
            noLog (bool): do not log request
            postData (str): HTTP POST data
            disableContentEncoding (bool): do not UTF-8 encode response body
            sizeLimit (int): size threshold
            headOnly (bool): use HTTP HEAD method
            verify (bool): use HTTPS SSL/TLS verification
            allow_redirects (bool): follow redirects and Refresh headers.
                With False the first answer is returned as is: a 30x with
                its 'location' header, a Refresh with its 'refresh' header.

        Returns:
            dict: HTTP response: 'code' (str, None when no answer came),
            'status', 'content', 'headers' (lower-case names), 'realurl'
            (the URL that gave the answer; for headOnly the Location a
            redirect names) and 'history': the URLs before realurl that
            answered with a redirect or a Refresh, in order, with
            credentials masked (removeUrlCreds). A module can check
            history for a hop that left the site. Masking can rewrite a
            hop's authority ("https://sid=1@other.example/&.site.example/"
            becomes "https://sid=XXX&.site.example/"), so a hop whose
            host is not a plain host name, or that keeps an '@', must
            count as off the site.
        """
        if not url or not isinstance(url, str):
            return None

        url = url.strip()

        try:
            parsed_url = urllib.parse.urlparse(url)
        except Exception:
            self.debug(f"Could not parse URL: {self.removeUrlCreds(url)}")
            return None

        if parsed_url.scheme != 'http' and parsed_url.scheme != 'https':
            self.debug(f"Invalid URL scheme for URL: {self.removeUrlCreds(url)}")
            return None

        header = dict()

        if isinstance(useragent, list):
            header['User-Agent'] = random.SystemRandom().choice(useragent)
        else:
            header['User-Agent'] = useragent

        # Add custom headers. keys() is read once per call (sfp_discord's
        # SingleUseHeaders relies on that).
        if isinstance(headers, dict):
            for k in list(headers.keys()):
                header[k] = str(headers[k])

        cookies = self._cookieArg(cookies)

        # Every URL that answered, in order
        visited = []
        hopUrl, hopHeader, hopCookies, hopPost = url, header, cookies, postData

        for refreshes in range(self._REFRESH_MAX_HOPS + 1):
            result, hops, complete = self._fetchOnce(hopUrl, hopCookies, timeout, hopHeader, noLog, hopPost,
                                                     disableContentEncoding, sizeLimit, headOnly, verify, allow_redirects)
            visited.extend(hops)
            if not complete:
                break

            target = self._refreshTarget(result['headers'].get('refresh'))
            if not target:
                break

            answered = result['realurl']
            try:
                nextUrl = urllib.parse.urljoin(answered, target)
            except ValueError:
                nextUrl = None
            # None also when urllib.parse and requests disagree on the host
            # ("https://evil.example\@site.example/"): never followed
            nextOrigin = _urlOrigin(nextUrl)
            nextScheme = nextOrigin[0] if nextOrigin else None

            reason = None
            if not allow_redirects:
                reason = "allow_redirects is False"
            elif nextScheme not in ('http', 'https'):
                reason = "it does not name an http(s) URL with an unambiguous host"
            elif nextScheme == 'http' and 'https' in (parsed_url.scheme, urllib.parse.urlsplit(answered).scheme):
                reason = "it would drop from https to plain http"
            elif nextUrl == answered:
                reason = "it names the same URL"
            elif refreshes == self._REFRESH_MAX_HOPS:
                reason = f"{self._REFRESH_MAX_HOPS} Refresh hops were followed already"

            if reason:
                self.debug(f"Not following the Refresh header of {self.removeUrlCreds(answered)}"
                           f"{' to ' + self.removeUrlCreds(nextUrl) if nextUrl else ''}: {reason}")
                break

            # The caller's credentials go along only while every hop so far
            # stayed on their origin; once dropped they stay dropped.
            chain = visited + [nextUrl]
            credentialed = hopHeader is header and all(_sameOrigin(a, b) for a, b in zip(chain, chain[1:], strict=False))
            if credentialed:
                hopHeader, hopCookies = header, cookies
            else:
                hopHeader, hopCookies = self._safeHeaders(header), None

            self.debug(f"Following the Refresh header of {self.removeUrlCreds(answered)} to {self.removeUrlCreds(nextUrl)}"
                       f"{'' if credentialed else ' without the request credentials (another origin)'}")
            hopUrl, hopPost = nextUrl, None

        # The last URL that answered is realurl, not history
        if hops:
            visited.pop()
        result['history'] = [self.removeUrlCreds(u) for u in visited]
        return result

    def _fetchOnce(
        self,
        url: str,
        cookies,
        timeout: int,
        header: dict,
        noLog: bool,
        postData: str,
        disableContentEncoding: bool,
        sizeLimit: int,
        headOnly: bool,
        verify: bool,
        allow_redirects: bool
    ) -> tuple:
        """Make one fetchUrl request (one Refresh hop), following 30x redirects if allowed.

        Args:
            url (str): URL to fetch
            cookies: dict or CookieJar
            timeout (int): timeout
            header (dict): request headers, User-Agent included
            noLog (bool): do not log request
            postData (str): HTTP POST data
            disableContentEncoding (bool): do not UTF-8 encode response body
            sizeLimit (int): size threshold
            headOnly (bool): use HTTP HEAD method
            verify (bool): use HTTPS SSL/TLS verification
            allow_redirects (bool): follow 30x redirects

        Returns:
            tuple: (result dict, the URLs that answered the GET/POST in
            order, whether the answer was read in full so that its Refresh
            header may be followed)
        """
        result = {
            'code': None,
            'status': None,
            'content': None,
            'headers': None,
            'realurl': url,
            'history': [],
        }

        request_log = []

        proxies = dict()
        if self.useProxyForUrl(url):
            proxies = {
                'http': self.socksProxy,
                'https': self.socksProxy,
            }

        btime = time.time()

        # The proxy URL carries the _socks4user/_socks5pwd credentials
        request_log.append(f"proxy={self._proxyForLog(self.socksProxy)}")
        request_log.append(f"user-agent={header.get('User-Agent')}")
        request_log.append(f"timeout={timeout}")
        request_log.append(f"cookies={self._cookieNames(cookies)}")

        if sizeLimit or headOnly:
            probes = [(url, header)]
            while probes:
                probeUrl, probeHeader = probes.pop(0)
                self._logFetch(noLog, f"Fetching (HEAD): {self.removeUrlCreds(probeUrl)} ({', '.join(request_log)})")

                try:
                    hdr = self.getSession().head(
                        probeUrl,
                        headers=probeHeader,
                        proxies=proxies,
                        verify=verify,
                        timeout=timeout
                    )
                except requests.exceptions.RequestException as e:
                    # The message of a requests error quotes the URL and
                    # headers: no traceback, only the scrubbed text
                    self._logFetch(noLog, f"Failed to connect to {self.removeUrlCreds(probeUrl)} (HEAD only): "
                                   f"{self._fetchErrorText(e, probeUrl, probeHeader)}", error=True)
                    return result, [], False
                except Exception as e:
                    self._logFetch(noLog, f"Unexpected exception ({self._fetchErrorText(e, probeUrl, probeHeader)}) "
                                   f"occurred fetching (HEAD only) URL: {self.removeUrlCreds(probeUrl)}",
                                   exc_info=True, error=True)
                    return result, [], False

                size = self._contentLength(hdr.headers)
                newloc = (hdr.headers.get('location') or '').strip()
                try:
                    result['realurl'] = urllib.parse.urljoin(probeUrl, newloc) if newloc else probeUrl
                except ValueError:
                    result['realurl'] = probeUrl
                result['code'] = str(hdr.status_code)

                if headOnly:
                    return result, [], False

                if size > sizeLimit:
                    return result, [], False

                # Check the size of the redirect target too, once
                nextUrl = result['realurl']
                if probeUrl == url and nextUrl != url and allow_redirects and _urlOrigin(nextUrl):
                    probes.append((nextUrl, header if _sameOrigin(url, nextUrl) else self._safeHeaders(header)))

        try:
            if postData:
                self._logFetch(noLog, f"Fetching (POST): {self.removeUrlCreds(url)} ({', '.join(request_log)})")
                res = self.getSession().post(
                    url,
                    data=postData,
                    headers=header,
                    proxies=proxies,
                    allow_redirects=allow_redirects,
                    cookies=cookies,
                    timeout=timeout,
                    verify=verify
                )
            else:
                self._logFetch(noLog, f"Fetching (GET): {self.removeUrlCreds(url)} ({', '.join(request_log)})")
                res = self.getSession().get(
                    url,
                    headers=header,
                    proxies=proxies,
                    allow_redirects=allow_redirects,
                    cookies=cookies,
                    timeout=timeout,
                    verify=verify
                )
        except requests.exceptions.RequestException as e:
            self._logFetch(noLog, f"Failed to connect to {self.removeUrlCreds(url)}: {self._fetchErrorText(e, url, header)}", error=True)
            return result, [], False
        except Exception as e:
            self._logFetch(noLog, f"Unexpected exception ({self._fetchErrorText(e, url, header)}) occurred fetching URL: "
                           f"{self.removeUrlCreds(url)}", exc_info=True, error=True)
            return result, [], False

        hops = [h.url for h in (getattr(res, 'history', None) or [])] + [res.url]
        complete = True

        try:
            result['headers'] = dict()
            result['realurl'] = res.url
            result['code'] = str(res.status_code)

            for name, value in res.headers.items():
                result['headers'][str(name).lower()] = str(value)

            # Sometimes content exceeds the size limit after decompression
            if sizeLimit and len(res.content) > sizeLimit:
                self.debug(f"Content exceeded size limit ({sizeLimit}), so returning no data just headers")
                return result, hops, False

            if disableContentEncoding:
                result['content'] = res.content
            else:
                for encoding in ("utf-8", "ascii"):
                    try:
                        result["content"] = res.content.decode(encoding)
                    except UnicodeDecodeError:
                        pass
                    else:
                        break
                else:
                    result["content"] = res.content

        except Exception as e:
            self.error(f"Unexpected exception ({self._fetchErrorText(e, url, header)}) occurred parsing response for URL: "
                       f"{self.removeUrlCreds(url)}", exc_info=True)
            result['content'] = None
            result['status'] = str(e)
            complete = False

        atime = time.time()
        t = str(atime - btime)
        self._logFetch(noLog, f"Fetched {self.removeUrlCreds(url)} ({len(result['content'] or '')} bytes in {t}s)")
        return result, hops, complete

    def checkDnsWildcard(self, target: str) -> bool:
        """Check if wildcard DNS is enabled for a domain by looking up a random subdomain.

        Args:
            target (str): domain

        Returns:
            bool: Domain returns DNS records for any subdomains
        """
        if not target:
            return False

        randpool = 'bcdfghjklmnpqrstvwxyz3456789'
        randhost = ''.join([random.SystemRandom().choice(randpool) for x in range(10)])

        if not self.resolveHost(randhost + "." + target):
            return False

        return True

    # NVD API 2.0 allows about 5 requests per rolling 30 seconds without an
    # API key and answers 403/429 beyond that. After a failed NVD request,
    # cveInfo() goes straight to the next source for this long.
    _NVD_BACKOFF_SECONDS = 30

    # Hours a fetched CVE record is reused for. NVD adds or revises scores
    # after a CVE is published, so a day is the longest we keep one.
    _CVE_CACHE_HOURS = 24

    _CVE_ID = re.compile(r'CVE-\d{4}-\d{4,}')

    @staticmethod
    def _cveRating(score) -> str:
        """Map a CVSS base score to the rating used in VULNERABILITY_CVE_* event types.

        Args:
            score: CVSS base score (int, float or numeric str)

        Returns:
            str: LOW, MEDIUM, HIGH or CRITICAL, or None for no usable score
        """
        try:
            score = float(score)
        except (TypeError, ValueError):
            return None
        if score >= 0 and score <= 3.9:
            return "LOW"
        if score >= 4.0 and score <= 6.9:
            return "MEDIUM"
        if score >= 7.0 and score <= 8.9:
            return "HIGH"
        if score >= 9.0:
            return "CRITICAL"
        return None

    @staticmethod
    def _englishDescription(descriptions) -> str:
        """Return the first English value of a CVE descriptions list.

        Args:
            descriptions (list): [{"lang": "en", "value": "..."}, ...]

        Returns:
            str: description, or None
        """
        for d in descriptions or []:
            if not isinstance(d, dict):
                continue
            if str(d.get('lang', '')).lower().startswith('en') and d.get('value'):
                return str(d['value']).strip()
        return None

    @classmethod
    def _cveFromNvd(cls, data: dict) -> tuple:
        """Extract the base score and description from an NVD API 2.0 reply.

        The score is taken from the newest CVSS version present
        (cvssMetricV40, then V31, V30, V2), preferring NVD's own Primary
        entry over a CNA's Secondary one.

        Args:
            data (dict): https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=... reply

        Returns:
            tuple: (score or None, description or None)
        """
        vulns = data.get('vulnerabilities') or []
        if not vulns or not isinstance(vulns[0], dict):
            return None, None

        cve = vulns[0].get('cve') or {}
        descr = cls._englishDescription(cve.get('descriptions'))

        metrics = cve.get('metrics') or {}
        for key in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
            entries = [
                m for m in metrics.get(key) or []
                if isinstance(m, dict) and isinstance(m.get('cvssData'), dict)
                and m['cvssData'].get('baseScore') is not None
            ]
            if not entries:
                continue
            primary = [m for m in entries if m.get('type') == 'Primary']
            return (primary or entries)[0]['cvssData']['baseScore'], descr

        return None, descr

    @classmethod
    def _cveFromCircl(cls, data: dict) -> tuple:
        """Extract the base score and description from a CIRCL Vulnerability-Lookup reply.

        cve.circl.lu serves CVE JSON 5 records (containers, cveMetadata,
        dataType CVE_RECORD). The score comes from the CNA's metrics, newest
        CVSS version first (cvssV4_0, cvssV3_1, cvssV3_0, cvssV2_0), and
        then from the ADP containers such as CISA's Vulnrichment. The
        pre-2024 CIRCL format, with top-level 'cvss' and 'summary', is still
        read if it turns up.

        Args:
            data (dict): https://cve.circl.lu/api/cve/<id> reply

        Returns:
            tuple: (score or None, description or None)
        """
        containers = data.get('containers') or {}
        cna = containers.get('cna') or {}
        adp = [a for a in containers.get('adp') or [] if isinstance(a, dict)]

        descr = cls._englishDescription(cna.get('descriptions'))
        if not descr:
            for a in adp:
                descr = cls._englishDescription(a.get('descriptions'))
                if descr:
                    break

        score = None
        for container in [cna] + adp:
            for key in ('cvssV4_0', 'cvssV3_1', 'cvssV3_0', 'cvssV2_0'):
                for m in container.get('metrics') or []:
                    v = m.get(key) if isinstance(m, dict) else None
                    if isinstance(v, dict) and v.get('baseScore') is not None:
                        score = v['baseScore']
                        break
                if score is not None:
                    break
            if score is not None:
                break

        if score is None and data.get('cvss') not in (None, ''):
            score = data['cvss']
        if not descr and data.get('summary'):
            descr = str(data['summary']).strip()

        return score, descr

    def _cveRecord(self, source: str, cveId: str) -> dict:
        """Fetch (or read from the cache) one source's record for a CVE.

        Only a 200 reply holding a JSON object is cached, so a rate-limit
        or error page is never reused.

        Args:
            source (str): 'nist' or 'circl'
            cveId (str): normalised CVE ID

        Returns:
            dict: parsed reply, or None
        """
        label = f"cveinfo-{source}-v2-{cveId}"
        cached = self.cacheGet(label, self._CVE_CACHE_HOURS)
        if cached:
            try:
                data = json.loads(cached)
                if isinstance(data, dict):
                    return data
            except ValueError:
                pass

        if source == 'nist':
            if time.time() < getattr(self, '_nvdBackoffUntil', 0):
                self.debug(f"Skipping NVD for {cveId}: backing off after a failed request")
                return None
            url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cveId}"
        else:
            url = f"https://cve.circl.lu/api/cve/{cveId}"

        res = self.fetchUrl(url, timeout=10)

        if not res or res.get('code') != '200' or not res.get('content'):
            code = res.get('code') if res else None
            self.debug(f"No {source.upper()} record for {cveId} (HTTP {code})")
            if source == 'nist':
                self._nvdBackoffUntil = time.time() + self._NVD_BACKOFF_SECONDS
            return None

        try:
            data = json.loads(res['content'])
        except ValueError as e:
            self.debug(f"Unable to parse CVE response from {source.upper()}: {e}")
            return None

        if not isinstance(data, dict):
            return None

        self.cachePut(label, res['content'])
        return data

    def cveInfo(self, cveId: str, sources: str = "nist,circl") -> (str, str):
        """Look up a CVE ID for more information in the first available source.

        The NVD API 2.0 is asked first and CIRCL's Vulnerability-Lookup (CVE
        JSON 5) second, by default. A source whose record has no CVSS score
        does not end the search: the next source may have one (from the CNA
        or CISA's Vulnrichment). The event type comes from the score:
        0-3.9 LOW, 4.0-6.9 MEDIUM, 7.0-8.9 HIGH, 9.0+ CRITICAL, and
        VULNERABILITY_GENERAL when no source has a score.

        Args:
            cveId (str): CVE ID, e.g. CVE-2018-15473
            sources (str): Comma-separated list of sources to query, in order. Options available are nist (or nvd) and circl

        Returns:
            (str, str): Appropriate event type and descriptive text
        """
        # VULNERABILITY_GENERAL is the generic type in case we don't have
        # a real/mappable CVE.
        eventType = "VULNERABILITY_GENERAL"
        fallback = (eventType, f"{cveId}\nScore: Unknown\nDescription: Unknown")

        if not isinstance(cveId, str):
            return fallback

        cveNorm = cveId.strip().upper()
        if not self._CVE_ID.fullmatch(cveNorm):
            self.debug(f"Not looking up {cveId}: not a CVE ID")
            return fallback

        parsers = {'nist': self._cveFromNvd, 'circl': self._cveFromCircl}
        bestDescr = None

        for source in str(sources or "").split(","):
            source = source.strip().lower()
            if source == 'nvd':
                source = 'nist'
            if source not in parsers:
                continue

            data = self._cveRecord(source, cveNorm)
            if data is None:
                continue

            try:
                score, descr = parsers[source](data)
            except Exception as e:
                self.debug(f"Unable to parse CVE response from {source.upper()}: {e}")
                continue

            bestDescr = bestDescr or descr
            rating = self._cveRating(score)
            if rating:
                return (f"VULNERABILITY_CVE_{rating}", f"{cveNorm}\n<SFURL>https://nvd.nist.gov/vuln/detail/{cveNorm}</SFURL>\n"
                        f"Score: {float(score):.1f}\nDescription: {descr or bestDescr or 'Unknown'}")

        if bestDescr:
            return (eventType, f"{cveNorm}\n<SFURL>https://nvd.nist.gov/vuln/detail/{cveNorm}</SFURL>\n"
                    f"Score: Unknown\nDescription: {bestDescr}")

        return (eventType, f"{cveNorm}\nScore: Unknown\nDescription: Unknown")

    def _googleError(self, response: dict, opts: dict) -> str:
        """Summarise a failed Custom Search API reply for logs and callers.

        Args:
            response (dict): fetchUrl result
            opts (dict): googleIterate options (the API key is masked out)

        Returns:
            str: reason, e.g. "API_KEY_INVALID: API key not valid. Please pass a valid API key."
        """
        if not response or response.get('code') is None:
            return "no response from the Google API"

        reason = None
        message = None
        try:
            err = json.loads(response.get('content') or '').get('error')
        except (ValueError, TypeError, AttributeError):
            err = None

        if isinstance(err, dict):
            message = err.get('message')
            for detail in err.get('details') or []:
                if isinstance(detail, dict) and detail.get('reason'):
                    reason = detail['reason']
                    break
            if not reason:
                errors = err.get('errors') or []
                if errors and isinstance(errors[0], dict):
                    reason = errors[0].get('reason')
            if not reason:
                reason = err.get('status')

        text = ": ".join(str(x) for x in (reason, message) if x) or f"HTTP {response.get('code')}"

        key = opts.get('api_key')
        if key:
            text = text.replace(str(key), "XXX")

        return self.removeUrlCreds(text)[:300]

    # googleIterate warns once per process
    _googleIterateWarned = False

    def googleIterate(self, searchString: str, opts: dict = None) -> dict:
        """Request search results from the Google Custom Search JSON API.

        Deprecated: no module calls it any more (sfp_googlesearch,
        sfp_socialprofiles and sfp_pastebin use spiderfoot.search), and
        Google closes the Custom Search JSON API on 2027-01-01. It keeps
        working until then and issues one DeprecationWarning per process.
        Use spiderfoot.search instead.

        The whole query is URL-encoded (':' is left as is, so 'site:x.com'
        stays readable), so quotes, '&', '#', '+' and non-ASCII text reach
        Google as written. Callers pass the plain query and must not encode
        it themselves.

        On success it returns:
        {
          "urls": a list of urls that match the query string,
          "items": [{"url": ..., "title": ..., "snippet": ...}] in the same order,
          "webSearchUrl": url for Google results page,
          "code": "200",
          "error": None,
        }

        On a failure, or when there are no results, it returns None, as it
        always has. With opts["report_errors"] set it returns a dict in every
        case instead: no results is the dict above with empty lists, and a
        failure has empty lists, "code" set to the HTTP status ("400",
        "403", "429", ..., or None when no reply came back) and "error" set
        to the reason, such as "API_KEY_INVALID: API key not valid. Please
        pass a valid API key." or "RATE_LIMIT_EXCEEDED: ...", so the caller
        can set errorState instead of retrying a dead key for every event.

        Options accepted:
            api_key: Custom Search API key
            cse_id: Programmable Search Engine ID (cx)
            useragent: User-Agent string to use
            timeout: API call timeout
            report_errors: return a dict describing failures instead of None

        Args:
            searchString (str): Google search query
            opts (dict): options, see above

        Returns:
            dict: Search results as {"webSearchUrl": "URL", "urls": [results], "items": [...], ...}
        """
        if not SpiderFoot._googleIterateWarned:
            SpiderFoot._googleIterateWarned = True
            warnings.warn(
                "SpiderFoot.googleIterate is deprecated: use spiderfoot.search. "
                "Google closes the Custom Search JSON API on 2027-01-01.",
                DeprecationWarning,
                stacklevel=2
            )

        if not searchString:
            return None

        if opts is None:
            opts = {}

        reportErrors = bool(opts.get("report_errors"))

        query = urllib.parse.quote(str(searchString), safe=':')
        params = urllib.parse.urlencode({
            "cx": opts.get("cse_id", ""),
            "key": opts.get("api_key", ""),
        })

        # We attempt to make the URL params look as authentically human as possible
        webParams = urllib.parse.urlencode({
            "ie": "utf-8",
            "oe": "utf-8",
            "aq": "t",
            "rls": "org.mozilla:en-US:official",
            "client": "firefox-a",
        })
        webSearchUrl = f"https://www.google.com/search?q={query}&{webParams}"

        def failure(code, error):
            self.error(f"Google Custom Search API request failed (HTTP {code}): {error}")
            if not reportErrors:
                return None
            return {"urls": [], "items": [], "webSearchUrl": webSearchUrl, "code": code, "error": error}

        response = self.fetchUrl(
            f"https://www.googleapis.com/customsearch/v1?q={query}&{params}",
            timeout=opts.get("timeout", 30),
            useragent=opts.get("useragent") or "SpiderFoot",
        )

        if not response or response.get('code') != '200':
            return failure(response.get('code') if response else None, self._googleError(response, opts))

        try:
            response_json = json.loads(response['content'])
        except (ValueError, TypeError):
            return failure('200', "the Google API response is not valid JSON")

        if not isinstance(response_json, dict):
            return failure('200', "the Google API response is not a JSON object")

        items = list()
        for k in response_json.get('items') or []:
            if not isinstance(k, dict) or not k.get('link'):
                continue
            items.append({
                "url": str(k['link']),
                "title": str(k.get('title') or ''),
                "snippet": str(k.get('snippet') or ''),
            })

        if not items and not reportErrors:
            return None

        return {
            "urls": [i["url"] for i in items],
            "items": items,
            "webSearchUrl": webSearchUrl,
            "code": "200",
            "error": None,
        }

# end of SpiderFoot class


class _ScrubbedLogArg:
    """Stands in for a log argument whose str() or repr() carried credentials."""

    __slots__ = ('_str', '_repr')

    def __init__(self, asStr: str, asRepr: str) -> None:
        self._str, self._repr = asStr, asRepr

    def __str__(self) -> str:
        return self._str

    def __repr__(self) -> str:
        return self._repr


class _Urllib3LogScrubber(logging.Filter):
    """Mask credentials in the request URLs that urllib3 logs.

    urllib3.connectionpool logs every request at DEBUG as
    '<scheme>://<host>:<port> "<method> <path>?<query> <version>" <status>
    <length>', so the API keys modules send in the query string (key=,
    api_key=, as Mojeek's and many other APIs take them) or in the path
    (abuse.ch exports, the Telegram Bot API, ...) reach every handler of the
    root logger once it is at DEBUG. SpiderFoot never sets that level
    itself, but an application embedding SpiderFoot, or a test run, often
    does. urllib3's retry and pool manager loggers repeat the path or URL
    the same way, and urllib3.connection logs the full URL at WARNING
    ("Failed to parse headers (url=...)") whenever a server sends a
    malformed header line, so that one reaches a handler at the default
    level too.

    The format string and each argument of a record are scrubbed with
    SpiderFoot.removeUrlCreds, one by one, so that a masked value never
    swallows the punctuation around it; an argument that is not a string is
    replaced when its str() or repr() carried credentials. A request path is
    joined to the host the record names apart from it (the request line,
    the "Retrying" warning) first, so that the host-anchored path patterns
    apply too; a bare path whose record names no host gets the query and
    user info patterns only. A record that cannot be rendered, before or
    after scrubbing, is withheld rather than passed on (logging would print
    a broken record's arguments to stderr as they are); no record is
    dropped.
    """

    MARKER = '_spiderfootUrlScrubber'
    # Every urllib3 logger that names a request path or URL. A filter on a
    # logger applies to that logger's own records only, not to those of
    # its children, so each is listed.
    LOGGERS = ('urllib3.connectionpool', 'urllib3.connection', 'urllib3.util.retry', 'urllib3.poolmanager')
    WITHHELD = "urllib3 log record withheld: it could not be checked for credentials"

    def __init__(self) -> None:
        super().__init__()
        setattr(self, self.MARKER, True)
        # removeUrlCreds and _scrubUrlInText read class attributes only;
        # SpiderFoot.__init__ is not run (it changes the ssl defaults).
        self._sf = SpiderFoot.__new__(SpiderFoot)

    @staticmethod
    def _pathHosts(record) -> dict:
        """Map the index of each request path argument to the full URL it is a path of.

        Args:
            record (logging.LogRecord): record

        Returns:
            dict: {argument index: URL}
        """
        args = record.args if isinstance(record.args, tuple) else ()
        found = {}
        # connectionpool's request line: scheme, host, port, method, url, version, status, length
        if (len(args) == 8 and isinstance(args[0], str) and isinstance(args[1], str)
                and isinstance(args[4], str) and args[4].startswith('/')):
            found[4] = f"{args[0]}://{args[1]}{args[4]}"
        # connectionpool's "Retrying (...) after connection broken by ...: <url>"
        # carries the host in an extra attribute
        retry = getattr(record, '__urllib3-retry-warning', None)
        if (isinstance(retry, dict) and isinstance(retry.get('host'), str)
                and len(args) == 3 and isinstance(args[2], str) and args[2].startswith('/')):
            found[2] = f"https://{retry['host']}{args[2]}"
        return found

    def _scrubText(self, text: str, url: str = None) -> str:
        if url:
            text = self._sf._scrubUrlInText(text, url)
        return self._sf.removeUrlCreds(text)

    def _scrubArg(self, arg, url: str = None):
        if isinstance(arg, str):
            return self._scrubText(arg, url)
        if arg is None or isinstance(arg, (bool, int, float)):
            return arg
        asStr, asRepr = str(arg), repr(arg)
        cleanStr, cleanRepr = self._scrubText(asStr), self._scrubText(asRepr)
        if (cleanStr, cleanRepr) == (asStr, asRepr):
            return arg
        return _ScrubbedLogArg(cleanStr, cleanRepr)

    def filter(self, record) -> bool:  # noqa: A003 (the logging.Filter API)
        """Scrub one record in place.

        Args:
            record (logging.LogRecord): record

        Returns:
            bool: always True
        """
        try:
            message = record.getMessage()
            args = record.args
            if isinstance(args, tuple):
                urls = self._pathHosts(record)
                args = tuple(self._scrubArg(a, urls.get(i)) for i, a in enumerate(args))
            elif isinstance(args, dict):
                args = {k: self._scrubArg(v) for k, v in args.items()}
            # As LogRecord.getMessage() renders it
            clean = str(self._scrubArg(record.msg))
            if args:
                clean = clean % args
        except Exception:
            record.msg, record.args = self.WITHHELD, ()
            return True
        if clean != message:
            record.msg, record.args = clean, ()
        return True

    @classmethod
    def install(cls) -> None:
        """Attach one scrubber to each of LOGGERS, unless one is there already (a reload of sflib)."""
        for name in cls.LOGGERS:
            logger = logging.getLogger(name)
            if not any(getattr(f, cls.MARKER, False) for f in logger.filters):
                logger.addFilter(cls())


_Urllib3LogScrubber.install()
