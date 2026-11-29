"""Web search providers for modules that find things through a search engine.

Every provider takes the SpiderFoot object (so requests go through
SpiderFoot.fetchUrl, with its proxy, logging and credential scrubbing) and
answers search() with a SearchResponse in one shape:

    provider = SearXNG(self.sf, base_url='https://searx.example.org',
                       timeout=self.opts['_fetchtimeout'],
                       useragent=self.opts['_useragent'])
    res = provider.search('site:spiderfoot.net', max_results=10)
    if res.fatal:
        # bad key, no access, quota used up, or a limiter that refuses
        # SpiderFoot: every later query fails too
        self.errorState = True
    for item in res.items:
        item.url, item.title, item.snippet
    for note in res.warnings:
        # e.g. SearXNG engines that did not answer, each reported once
        self.info(note)

`items` holds every result collected, even when a later page failed, so a
caller can use them and still look at `status`. Queries are passed as
written (operators such as site: and "quoted phrases" included); the
provider does all URL encoding. Without max_results a search asks for one
page.

Modules that let the operator choose build all the candidates and pick one:

    providers = candidates(self.sf, searxng_url=..., mojeek_api_key=..., google_api_key=...)
    provider = pick(providers, method)   # 'auto', 'searxng', 'mojeek' or 'google'
    ...
    if res.fatal:
        provider = fallback(providers, method, failed=[provider])

'auto' takes the first one configured, in this order: the operator's own
SearXNG instance, the Mojeek Search API, then Google until its shutdown.
When the chosen one refuses SpiderFoot for good (res.fatal), fallback()
names the next one configured, so a SearXNG instance that does not allow
format=json does not stop a module that also has a Mojeek or Google key.
A method that names one provider never falls back.

Providers
---------
searxng  The operator's own SearXNG instance, through its JSON API
         (GET <base>/search?q=...&format=json&pageno=N, docs/dev/search_api.rst
         in github.com/searxng/searxng). There is no default instance: public
         instances mostly disable format=json, and the limiter that public
         instances run allows 4 API requests an hour per address
         (searx/botdetection/ip_limit.py, API_MAX) and answers anything
         without "text/html" in Accept with HTTP 429. The instance must list
         json in search.formats of its settings.yml (it answers 403
         otherwise) and must exempt SpiderFoot from its limiter (pass_ip in
         limiter.toml) or run without one. Results are only as good as the
         engines the instance asks: not every engine honours site:
         (SearXNG's docs/dev/search_api.rst) or quoted phrases, and most of
         its general web engines read the upstream engine's result pages
         (use_official_api: False in their about blocks), which is the
         operator's choice; docs/search.md has the list.
mojeek   The Mojeek Search API (https://www.mojeek.com/services/search/web-search-api/),
         an independent index. Storing results needs a plan with storage
         rights: Mojeek's API terms (https://www.mojeek.com/about/legal/api-terms.html,
         read 2026-11-29) say "Do not compile, copy or store any Data unless
         you subscribe to a plan with storage rights. Without storage rights,
         do not cache any Data except temporarily, to serve the same user, for
         up to 1 hour." The Business (GBP 3 per 1,000 requests) and Enterprise
         plans have them ("storage rights which permit indefinite data
         retention"); the Startup plan does not. SpiderFoot keeps every
         event in its scan database, so use a Business or Enterprise key.
google   Google Programmable Search Engine, through the Custom Search JSON
         API. Google closed it to new customers and discontinues it on
         2027-01-01 (https://developers.google.com/custom-search/v1/overview).
         Engines created since 2026-01-20 can only search up to 50 listed
         domains, so a site: query outside that list returns nothing; the
         public SpiderFoot engine (DEFAULT_CSE_ID) predates that and searches
         the whole web. Kept, last in 'auto', for existing users until the
         shutdown, although its terms do not allow keeping results: the
         Programmable Search Engine Terms of Service
         (https://support.google.com/programmable-search/answer/1714300,
         read 2026-11-29), 1.3: "You may not in any way frame, cache or
         modify the Results produced by Google, except as otherwise agreed
         to between You and Google"; 1.4(a) also bars filtering or
         reordering them.

Not provided
------------
The terms of these were read on 2026-11-29; docs/search.md quotes the
clauses in full.

Brave Search API: the Search API Terms of Use (1 Sep 2026, section 3(b)(i))
bar storing, caching or creating a database of Search Results "other than
transient storage"; storage needs a custom plan through Brave's sales. For
reference, the API answers a missing or bad token with HTTP 422 and
{"type": "ErrorResponse", "error": {"code": "SUBSCRIPTION_TOKEN_INVALID", ...}}.
Kagi Search API: the Kagi API Terms of Service (effective 2026-09-22) say
"You may not: Store, cache, or build a database of Results beyond the
transient caching needed to operate your application."
Exa: Terms of Service 4.2(a) forbid copying or reproducing "any information
... obtained from or through, the Services, except for temporary files that
are automatically cached by your web browser"; 1.2(c) also licenses every
query and result to Exa, perpetually.
Tavily: the Platform Terms (4 May 2026) grant no right to keep Output, take
a perpetual licence to every query (9.2) and bar use with products for
"surveillance" (3.2(xiv)).
SerpApi and DataForSEO: both resell results scraped from search engines'
own result pages (SerpApi's terms speak of "scraping and parsing search
engine results"; Google's DMCA suit over it, filed in December 2025, was
dismissed in July 2026, partly with leave to amend, and the amended
complaint on 9 November 2026, again with leave to amend), and
DataForSEO's terms (7.2) make the customer answer for "any use of SERP data
that violates the terms of service ... of the search engine providers".
Yandex Search API (Yandex Cloud): its terms (7 Sep 2026, 3.2) only allow
using results "for the purpose of their use on the Customer's product ...
without alteration of results order" and say nothing about keeping them;
SpiderFoot filters and reorders results and keeps them.
Bing Web Search API: retired on 2025-08-11.
"""

import base64
import datetime
import json
import re
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import Optional

# SearchResponse.status values
OK = "ok"                              # the provider answered; items may be empty
AUTH = "auth"                          # key, address or other required setting missing or invalid, or not allowed to use the API
QUOTA = "quota"                        # the daily or monthly quota is used up
GONE = "gone"                          # HTTP 404/410: the endpoint, or the engine it names, does not exist
BLOCKED = "blocked"                    # a limiter or bot check in front of the service refuses SpiderFoot
RATE_LIMITED = "rate_limited"          # still rate limited after waiting and retrying
BAD_REQUEST = "bad_request"            # the provider rejected this query
UNAVAILABLE = "unavailable"            # no reply, a server error, or every engine failed
INVALID_RESPONSE = "invalid_response"  # HTTP 200 but not the documented JSON

# Failures that every later query would hit too.
FATAL = frozenset({AUTH, QUOTA, GONE, BLOCKED})


def _clean(text) -> str:
    """Collapse the line breaks and runs of spaces providers put in snippets."""
    return " ".join(str(text or "").split())


def _int(value) -> Optional[int]:
    """The value as an int, or None when it is missing or not a number."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _text(response: dict) -> str:
    content = (response or {}).get("content")
    if isinstance(content, bytes):
        content = content.decode("utf-8", errors="replace")
    return str(content or "")


def _json(text: str):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


def _html_title(text: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
    if not m:
        return ""
    title = re.sub(r"&#0*39;|&apos;", "'", m.group(1))
    title = title.replace("&quot;", '"').replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
    return _clean(title)[:80]


@dataclass(frozen=True)
class SearchItem:
    """One search result."""

    url: str
    title: str = ""
    snippet: str = ""

    @property
    def text(self) -> str:
        """Title and snippet together, for matching keywords against."""
        return f"{self.title}\n{self.snippet}"


@dataclass
class SearchResponse:
    """The outcome of one search, across all the pages it took."""

    provider: str
    query: str
    status: str = OK
    items: list = field(default_factory=list)
    code: Optional[str] = None    # HTTP status of the last request, None when no reply came back
    error: Optional[str] = None   # why it failed, with credentials removed
    total: Optional[int] = None   # the provider's estimate of all matches
    more: bool = False            # the provider has results beyond those collected
    requests: int = 0             # HTTP requests made, retries included
    warnings: list = field(default_factory=list)  # things the caller should report once, e.g. engines that failed

    @property
    def ok(self) -> bool:
        return self.status == OK

    @property
    def fatal(self) -> bool:
        """Whether retrying with another query is pointless (bad key, no access, quota used up, blocked)."""
        return self.status in FATAL

    @property
    def urls(self) -> list:
        return [i.url for i in self.items]

    def as_dict(self) -> dict:
        return {
            "provider": self.provider,
            "query": self.query,
            "status": self.status,
            "code": self.code,
            "error": self.error,
            "total": self.total,
            "more": self.more,
            "warnings": list(self.warnings),
            "items": [asdict(i) for i in self.items],
        }

    def to_json(self) -> str:
        return json.dumps(self.as_dict(), ensure_ascii=False)


class SearchProvider:
    """Common paging, retry and error handling. Subclasses implement _url() and _parse()."""

    name = ""
    label = ""
    page_size = 10       # most results one request may ask for
    result_limit = 100   # most results the provider will page through
    max_pages = None     # most requests one search may make, None for no limit beyond result_limit
    retries = 1          # extra attempts after a short-term rate limit
    retry_wait = 2       # seconds to wait before retrying, when no Retry-After is given
    max_retry_wait = 10  # never wait longer than this

    def __init__(self, sf, timeout: int = 30, useragent="SpiderFoot"):
        self.sf = sf
        self.timeout = timeout
        self.useragent = useragent or "SpiderFoot"

    @property
    def configured(self) -> bool:
        """Whether everything the provider needs is set."""
        return self.problem is None

    @property
    def problem(self) -> Optional[str]:
        """Why the provider cannot be used as configured, or None when it can."""
        raise NotImplementedError

    @property
    def attempted(self) -> bool:
        """Whether the operator set anything for this provider (so a problem is worth reporting)."""
        return False

    @property
    def available(self) -> bool:
        """Whether the service still exists (Google's API ends on a known date)."""
        return True

    def _secrets(self) -> list:
        """Values to mask in error messages."""
        return []

    def _headers(self) -> dict:
        return None

    def _url(self, query: str, offset: int, count: int, page: int) -> str:
        """URL for `count` results starting at the 0-based `offset`, the `page`th request (0-based) of this search.

        Returns None when the provider cannot go that far.
        """
        raise NotImplementedError

    def _parse(self, response: dict) -> dict:
        """Turn one fetchUrl response into a dict with status, error, items, total and more.

        It may also give "next", the 0-based offset of the next page as the
        provider states it (without one, the next page starts after the
        items this page returned), and "warnings", notes for the caller.
        """
        raise NotImplementedError

    def _scrub(self, text: str) -> str:
        text = str(text)
        # Longest first, so a token is masked whole before any part of it;
        # one or two characters would mask every occurrence of them instead.
        for secret in sorted((str(s) for s in self._secrets() if s), key=len, reverse=True):
            if len(secret) >= 4:
                text = text.replace(secret, "XXX")
        if hasattr(self.sf, "removeUrlCreds"):
            text = self.sf.removeUrlCreds(text)
        return text[:400]

    def _retry_after(self, response: dict) -> float:
        value = ((response or {}).get("headers") or {}).get("retry-after")
        try:
            wait = float(value)
        except (TypeError, ValueError):
            wait = self.retry_wait
        return max(0.0, min(wait, self.max_retry_wait))

    def _fetch_page(self, res: SearchResponse, url: str) -> dict:
        attempt = 0
        while True:
            res.requests += 1
            response = self.sf.fetchUrl(url, timeout=self.timeout, useragent=self.useragent, headers=self._headers())
            res.code = response.get("code") if response else None
            if not response or response.get("code") is None:
                page = {"status": UNAVAILABLE, "error": f"no reply from {self.label}"}
            else:
                page = self._parse(response)
            if page["status"] != RATE_LIMITED or attempt >= self.retries:
                return page
            attempt += 1
            wait = self._retry_after(response)
            self.sf.debug(f"{self.label} rate limited the request; retrying in {wait:g}s")
            time.sleep(wait)

    def search(self, query: str, max_results: int = None) -> SearchResponse:
        """Run `query` and collect up to `max_results` results (one page when not given).

        Args:
            query (str): the query as a person would type it, operators included
            max_results (int): stop after this many results; paging stops
                earlier when the provider has no more

        Returns:
            SearchResponse
        """
        res = SearchResponse(provider=self.name, query=str(query or ""))

        if not query:
            res.status = BAD_REQUEST
            res.error = "empty query"
            return res

        if not self.configured:
            res.status = AUTH
            res.error = self._scrub(self.problem)
            return res

        wanted = _int(max_results)
        if wanted is None or wanted < 1:
            # One page, however many results the provider puts on it.
            wanted, pages = self.result_limit, 1
        else:
            wanted, pages = min(wanted, self.result_limit), self.max_pages

        seen = set()
        offset = 0
        page = 0
        while len(res.items) < wanted and (pages is None or page < pages):
            url = self._url(res.query, offset, min(self.page_size, wanted - len(res.items)), page)
            if not url:
                break

            reply = self._fetch_page(res, url)
            page += 1
            res.status = reply["status"]
            res.warnings.extend(self._scrub(w) for w in reply.get("warnings") or [])
            if res.status != OK:
                res.error = self._scrub(reply.get("error") or f"HTTP {res.code}")
                return res

            if reply.get("total") is not None:
                res.total = reply["total"]
            res.more = bool(reply.get("more"))

            items = reply.get("items") or []
            new = 0
            for item in items:
                if item.url in seen:
                    continue
                seen.add(item.url)
                res.items.append(item)
                new += 1

            # A page with nothing new (SearXNG repeating itself) ends it too.
            if not new or not res.more:
                break

            # A page can come back short (Google drops near-duplicates) while
            # the provider's next page still starts a full page later, so
            # follow its offset instead of re-asking for results already seen.
            nxt = reply.get("next")
            if isinstance(nxt, int) and nxt > offset:
                offset = nxt
            else:
                offset += len(items)

        if len(res.items) > wanted:
            res.items = res.items[:wanted]
            res.more = True
        return res


class SearXNG(SearchProvider):
    """The operator's own SearXNG instance, through its JSON API.

    Request: GET <base>/search?q=<query>&format=json&pageno=<n>, plus engines,
    categories, language and safesearch when set (docs/dev/search_api.rst
    and searx/webadapter.py in github.com/searxng/searxng; unknown engine
    and category names are ignored by the instance). The reply is
    searx/webutils.py get_json_response(): {"query", "results": [{"url",
    "title", "content", ...}], "answers", "corrections", "infoboxes",
    "suggestions", "unresponsive_engines": [[engine, reason], ...]}; older
    releases add "number_of_results" (0 when unknown). It says nothing about
    further pages, so paging goes on while a page holds at least 10 results
    and brings new ones, up to max_pages; every page is another round of
    queries to the instance's engines.

    Failures, from searx/webapp.py, searx/limiter.py and searx/botdetection
    at commit 254cb81591b13db0814f1dd2f38e20143839681a:
      403  format=json is not in search.formats (flask.abort(403), werkzeug's
           "403 Forbidden" page), or a reverse proxy refused the request
      429  the limiter: "Too Many Requests" (botdetection/_helpers.py) or
           "IP is on BLOCKLIST - ..."; SpiderFoot cannot pass its header
           checks (Accept must contain text/html), so this is permanent
           until SpiderFoot's address is in pass_ip of limiter.toml
      200  an HTML page: a bot check in front of the instance, or the
           limiter's redirect to the start page
      400  {"error": "Invalid value ... for parameter ..."}
      500  {"error": "search error"}

    Credentials for a reverse proxy in front of the instance go in one
    extra header ("Name: value") and/or HTTP basic auth (user:password in
    the base URL also works and is moved into the header). They are sent
    as headers, which fetchUrl does not log, and are masked in errors.
    """

    name = "searxng"
    label = "SearXNG"
    page_size = 10
    result_limit = 100
    max_pages = 5

    # searx/webutils.py VALID_LANGUAGE_CODE, plus 'auto' (searx/webadapter.py parse_lang)
    LANGUAGE = re.compile(r'^(?:auto|[a-z]{2,3}(?:-[a-zA-Z]{2})?)$')
    HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

    def __init__(self, sf, base_url: str, engines: str = "", categories: str = "", language: str = "",  # noqa: S107 - empty defaults
                 safesearch="", auth_header: str = "", username: str = "", password: str = "",
                 timeout: int = 30, useragent="SpiderFoot"):
        super().__init__(sf, timeout=timeout, useragent=useragent)
        self._problem = None
        self._given = bool(str(base_url or "").strip())
        self._reported = set()
        self.base_url = ""
        self.username = str(username or "")
        self.password = str(password or "")
        self.engines = self._list(engines)
        self.categories = self._list(categories)
        self.language = str(language or "").strip()
        self.safesearch = str(safesearch if safesearch is not None else "").strip()
        self._header = None

        url = str(base_url or "").strip()
        if not url:
            self._problem = "no SearXNG instance URL set"
        else:
            self._set_base(url)

        if self._problem is None and self.language and not self.LANGUAGE.match(self.language):
            self._problem = f"'{self.language}' is not a SearXNG language code (for example en, en-US, all or auto)"
        if self._problem is None and self.safesearch not in ("", "0", "1", "2"):
            self._problem = f"safesearch must be 0, 1 or 2, not '{self.safesearch}'"

        header = str(auth_header or "").strip()
        if header:
            name, sep, value = header.partition(":")
            name, value = name.strip(), value.strip()
            if not sep or not value or not self.HEADER_NAME.match(name):
                if self._problem is None:
                    self._problem = "the extra header must be written as 'Name: value'"
            else:
                self._header = (name, value)

    @staticmethod
    def _list(value) -> str:
        if isinstance(value, (list, tuple)):
            value = ",".join(str(v) for v in value)
        return ",".join(v.strip() for v in str(value or "").split(",") if v.strip())

    def _set_base(self, url: str) -> None:
        try:
            p = urllib.parse.urlsplit(url)
            host = p.hostname
            port = p.port
        except ValueError:
            p, host, port = None, None, None
        if p is None or p.scheme.lower() not in ("http", "https") or not host:
            self._problem = "the SearXNG URL must start with http:// or https:// and name a host"
            return
        if p.query or p.fragment:
            self._problem = ("the SearXNG URL must not carry a query string or fragment; "
                             "put credentials in the extra header or basic-auth options")
            return
        if p.username is not None and not (self.username or self.password):
            self.username = urllib.parse.unquote(p.username)
            self.password = urllib.parse.unquote(p.password or "")
        netloc = f"[{host}]" if ":" in host else host
        if port:
            netloc += f":{port}"
        path = p.path.rstrip("/")
        if path.endswith("/search"):
            path = path[:-len("/search")]
        self.base_url = f"{p.scheme.lower()}://{netloc}{path}"

    @property
    def problem(self) -> Optional[str]:
        return self._problem

    @property
    def attempted(self) -> bool:
        return self._given

    def _basic(self) -> Optional[str]:
        if not (self.username or self.password):
            return None
        return base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")

    def _secrets(self) -> list:
        secrets = [self.password, self._basic()]
        if self._header:
            value = self._header[1]
            secrets.append(value)
            secrets.extend(part for part in value.split() if len(part) >= 8)
        return [s for s in secrets if s]

    def _headers(self) -> dict:
        headers = {"Accept": "application/json"}
        basic = self._basic()
        if basic:
            headers["Authorization"] = f"Basic {basic}"
        if self._header:
            headers[self._header[0]] = self._header[1]
        return headers

    def _url(self, query: str, offset: int, count: int, page: int) -> str:
        params = [("q", query), ("format", "json"), ("pageno", page + 1)]
        if self.engines:
            params.append(("engines", self.engines))
        if self.categories:
            params.append(("categories", self.categories))
        if self.language:
            params.append(("language", self.language))
        if self.safesearch:
            params.append(("safesearch", self.safesearch))
        return f"{self.base_url}/search?{urllib.parse.urlencode(params, quote_via=urllib.parse.quote)}"

    @staticmethod
    def _engines(value) -> list:
        """unresponsive_engines as (engine, reason) pairs."""
        pairs = []
        for entry in value if isinstance(value, list) else []:
            if isinstance(entry, (list, tuple)) and entry:
                pairs.append((str(entry[0]), str(entry[1]) if len(entry) > 1 else ""))
            elif isinstance(entry, str):
                pairs.append((entry, ""))
        return pairs

    @staticmethod
    def _describe(pairs) -> str:
        return ", ".join(f"{e} ({r})" if r else e for e, r in pairs)

    def _error(self, code: str, text: str, data) -> dict:
        message = _clean(data.get("error")) if isinstance(data, dict) else ""
        where = f"{self.base_url}/search"

        if code == "403":
            # werkzeug's Forbidden page (flask.abort(403) in searx/webapp.py search()); nginx's own
            # 403 page has the same <title>, so match werkzeug's description.
            if "permission to access the requested resource" in text:
                return {"status": AUTH, "error": (
                    f"HTTP 403: the instance at {self.base_url} does not allow format=json. "
                    "Add json to search.formats in its settings.yml (search: formats: [html, json]) and restart it.")}
            return {"status": AUTH, "error": (
                f"HTTP 403 from {self.base_url} or a proxy in front of it. If the instance lists json in "
                "search.formats of its settings.yml, check the extra header and basic-auth options.")}
        if code == "401":
            return {"status": AUTH, "error": (
                f"HTTP 401: {self.base_url} asks for credentials; set the extra header or basic-auth options "
                "for the proxy in front of the instance.")}
        if code == "429":
            body = _clean(text)
            if body == "Too Many Requests" or body.startswith("IP is on BLOCKLIST"):
                return {"status": BLOCKED, "error": (
                    f"HTTP 429, {body}: the SearXNG limiter refuses SpiderFoot's requests. On your own instance add "
                    "SpiderFoot's address to pass_ip in limiter.toml ([botdetection.ip_lists]), or set "
                    "server.limiter and server.public_instance to false in settings.yml.")}
            return {"status": RATE_LIMITED, "error": f"HTTP 429 from {self.base_url}" + (f", {message}" if message else "")}
        if code in ("404", "410"):
            return {"status": GONE, "error": f"HTTP {code}: no SearXNG search endpoint at {where}; check the instance URL."}
        if code.startswith("4"):
            return {"status": BAD_REQUEST, "error": f"HTTP {code}" + (f", {message}" if message else "")}
        return {"status": UNAVAILABLE, "error": f"HTTP {code}" + (f", {message}" if message else "")}

    def _parse(self, response: dict) -> dict:
        code = str(response.get("code"))
        text = _text(response)
        data = _json(text)

        if code != "200":
            return self._error(code, text, data)

        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            if re.search(r"<html|<!doctype html", text[:2000], re.IGNORECASE):
                title = _html_title(text)
                landed = urllib.parse.urlsplit(str(response.get("realurl") or "")).path
                redirected = f", after a redirect to {landed}" if landed and not landed.rstrip("/").endswith("/search") else ""
                return {"status": BLOCKED, "error": (
                    f"HTTP 200 but an HTML page{f' ({title})' if title else ''}{redirected} instead of JSON: a bot check "
                    "or login page in front of the instance, or the SearXNG limiter sending the request to its start "
                    "page. Exempt SpiderFoot's address from both (pass_ip in limiter.toml), or set the extra header or "
                    "basic-auth options for a login proxy.")}
            return {"status": INVALID_RESPONSE, "error": "the reply is not SearXNG's JSON (no results list)"}

        items = []
        for r in data["results"]:
            if not isinstance(r, dict):
                continue
            url = r.get("url")
            if not isinstance(url, str) or not url.lower().startswith(("http://", "https://")):
                continue
            items.append(SearchItem(url=url, title=_clean(r.get("title")), snippet=_clean(r.get("content"))))

        failed = self._engines(data.get("unresponsive_engines"))
        if not items and failed:
            self._reported.update(e for e, _ in failed)
            return {"status": UNAVAILABLE, "error": f"no results; engines that did not answer: {self._describe(failed)}"}

        new = [(e, r) for e, r in failed if e not in self._reported]
        self._reported.update(e for e, _ in new)
        warnings = [f"engines that did not answer: {self._describe(new)}"] if new else []

        total = _int(data.get("number_of_results"))
        return {
            "status": OK,
            "items": items,
            "total": total if total else None,
            # The reply does not say whether there are more pages. Engines give
            # about 10 results a page each, so a shorter merged page is taken
            # as the last rather than asking every engine again.
            "more": len(items) >= self.page_size,
            "warnings": warnings,
        }


class MojeekSearch(SearchProvider):
    """The Mojeek Search API.

    https://www.mojeek.com/support/api/search/request_parameters.html: q, s
    (1-based start, "11 = first result of second page"), t (results per
    request, default 10), fmt=json, api_key; the Quickstart
    (support/api/search/quickstart.html) calls https://api.mojeek.com/search.
    Plans allow up to 10 (Startup), 40 (Business) or 100 (Enterprise)
    results per request; 10 works on all of them.

    The reply (support/api/search/json_response.html) is {"response":
    {"status": "OK", "head": {"results": <total>, "return": <n>, ...},
    "results": [{"url", "title", "desc", ...}]}}. Errors come back as HTTP
    200 with another status: "Access Denied: invalid key/password" for a
    bad key (live, 2026-11-29) or "ERROR: Daily Limit Reached" (documented).
    Without api_key the endpoint answers HTTP 403 with an empty body.
    """

    name = "mojeek"
    label = "Mojeek Search API"
    endpoint = "https://api.mojeek.com/search"
    page_size = 10
    result_limit = 100

    def __init__(self, sf, api_key: str, timeout: int = 30, useragent="SpiderFoot"):
        super().__init__(sf, timeout=timeout, useragent=useragent)
        self.api_key = str(api_key or "").strip()

    @property
    def problem(self) -> Optional[str]:
        return None if self.api_key else "no Mojeek Search API key set"

    @property
    def attempted(self) -> bool:
        return bool(self.api_key)

    def _secrets(self) -> list:
        return [self.api_key]

    def _url(self, query: str, offset: int, count: int, page: int) -> str:
        params = {"q": query, "fmt": "json"}
        if offset:
            params["s"] = offset + 1
        if count != 10:
            params["t"] = count
        params["api_key"] = self.api_key
        return f"{self.endpoint}?{urllib.parse.urlencode(params, quote_via=urllib.parse.quote)}"

    def _parse(self, response: dict) -> dict:
        code = str(response.get("code"))
        data = _json(_text(response))
        body = data.get("response") if isinstance(data, dict) else None

        if code != "200":
            if code in ("401", "403"):
                return {"status": AUTH, "error": f"HTTP {code}: the request carried no valid API key"}
            if code == "429":
                return {"status": RATE_LIMITED, "error": "HTTP 429: more queries per second than the plan allows"}
            if code in ("404", "410"):
                return {"status": GONE, "error": f"HTTP {code}: no Mojeek Search API at {self.endpoint}"}
            if code.startswith("4"):
                return {"status": BAD_REQUEST, "error": f"HTTP {code}"}
            return {"status": UNAVAILABLE, "error": f"HTTP {code}"}

        if not isinstance(body, dict):
            return {"status": INVALID_RESPONSE, "error": "the reply is not a JSON object with a response member"}

        status = _clean(body.get("status"))
        if status.upper() != "OK":
            lower = status.lower()
            if "denied" in lower or "key" in lower:
                kind = AUTH
            elif "limit" in lower:
                kind = QUOTA
            else:
                kind = BAD_REQUEST
            return {"status": kind, "error": f"Mojeek status: {status or 'missing'}"}

        items = []
        for r in body.get("results") or []:
            if isinstance(r, dict) and isinstance(r.get("url"), str) and r["url"]:
                items.append(SearchItem(url=r["url"], title=_clean(r.get("title")), snippet=_clean(r.get("desc"))))

        head = body.get("head") if isinstance(body.get("head"), dict) else {}
        total = _int(head.get("results"))
        start = _int(head.get("start")) or 1
        more = bool(items) and (total is None or (start - 1) + len(items) < total)
        return {"status": OK, "items": items, "total": total, "more": more}


class GoogleSearch(SearchProvider):
    """Google Programmable Search Engine through the Custom Search JSON API.

    https://developers.google.com/custom-search/v1/reference/rest/v1/cse/list:
    num is 1-10, start is the 1-based index of the first result, and
    "setting the sum of start + num to a number greater than 100 will
    produce an error". The free quota is 100 queries a day; each page is a
    query.
    """

    name = "google"
    label = "Google Programmable Search"
    endpoint = "https://www.googleapis.com/customsearch/v1"
    DEFAULT_CSE_ID = "013611106330597893267:tfgl3wxdtbp"
    SUNSET = datetime.date(2027, 1, 1)
    page_size = 10
    result_limit = 100

    def __init__(self, sf, api_key: str, cse_id: str = DEFAULT_CSE_ID, timeout: int = 30, useragent="SpiderFoot"):
        super().__init__(sf, timeout=timeout, useragent=useragent)
        self.api_key = str(api_key or "").strip()
        self.cse_id = str(cse_id or "").strip()

    @property
    def problem(self) -> Optional[str]:
        if not self.api_key:
            return "no Google API key set"
        if not self.cse_id:
            return "no Google Custom Search Engine ID set"
        return None

    @property
    def attempted(self) -> bool:
        return bool(self.api_key)

    @property
    def available(self) -> bool:
        return self.today() < self.SUNSET

    @staticmethod
    def today() -> datetime.date:
        return datetime.date.today()

    def _secrets(self) -> list:
        return [self.api_key]

    def _url(self, query: str, offset: int, count: int, page: int) -> str:
        start = offset + 1
        count = min(count, 100 - start)
        if count < 1:
            return None
        params = {"q": query, "cx": self.cse_id}
        if count != 10:
            params["num"] = count
        if start > 1:
            params["start"] = start
        params["key"] = self.api_key
        return f"{self.endpoint}?{urllib.parse.urlencode(params, quote_via=urllib.parse.quote)}"

    def _error(self, code: str, data) -> dict:
        err = data.get("error") if isinstance(data, dict) else None
        if not isinstance(err, dict):
            err = {}

        reasons = []
        quota_limit = ""
        for detail in err.get("details") or []:
            if isinstance(detail, dict):
                if detail.get("reason"):
                    reasons.append(str(detail["reason"]))
                quota_limit = quota_limit or str((detail.get("metadata") or {}).get("quota_limit") or "")
        for e in err.get("errors") or []:
            if isinstance(e, dict) and e.get("reason"):
                reasons.append(str(e["reason"]))

        message = _clean(err.get("message"))
        reason = reasons[0] if reasons else str(err.get("status") or "")
        text = ": ".join(x for x in (reason, message) if x) or f"HTTP {code}"

        if code == "429":
            daily = "perday" in quota_limit.lower() or "per day" in message.lower()
            status = QUOTA if daily else RATE_LIMITED
        elif code in ("401", "403") or "API_KEY_INVALID" in reasons:
            status = AUTH
        elif code in ("404", "410"):
            status = GONE
        elif code.startswith("4"):
            status = BAD_REQUEST
        else:
            status = UNAVAILABLE

        if not self.available:
            text += f" (Google discontinued the Custom Search JSON API on {self.SUNSET.isoformat()})"

        return {"status": status, "error": f"HTTP {code}, {text}"}

    def _parse(self, response: dict) -> dict:
        code = str(response.get("code"))
        data = _json(response.get("content") or "")

        if code != "200":
            return self._error(code, data)

        if not isinstance(data, dict):
            return {"status": INVALID_RESPONSE, "error": "the reply is not a JSON object"}

        items = []
        for k in data.get("items") or []:
            if isinstance(k, dict) and k.get("link"):
                items.append(SearchItem(url=str(k["link"]), title=_clean(k.get("title")), snippet=_clean(k.get("snippet"))))

        info = data.get("searchInformation")
        total = _int(info.get("totalResults")) if isinstance(info, dict) else None

        queries = data.get("queries")
        next_page = queries.get("nextPage") if isinstance(queries, dict) else None

        # queries.nextPage[0].startIndex is the 1-based start of the next page.
        nxt = None
        if isinstance(next_page, list) and next_page and isinstance(next_page[0], dict):
            start = _int(next_page[0].get("startIndex"))
            nxt = start - 1 if start is not None else None

        return {
            "status": OK,
            "items": items,
            "total": total,
            "more": bool(next_page),
            "next": nxt,
        }


# Providers by the name a module's option uses, in the order 'auto' tries them.
PROVIDERS = {
    SearXNG.name: SearXNG,
    MojeekSearch.name: MojeekSearch,
    GoogleSearch.name: GoogleSearch,
}

# Values a module's search method option takes.
METHODS = ("auto",) + tuple(PROVIDERS)


def candidates(sf, *, searxng_url: str = "", searxng_engines: str = "", searxng_auth_header: str = "",
               searxng_username: str = "", searxng_password: str = "", mojeek_api_key: str = "",  # noqa: S107 - empty defaults
               google_api_key: str = "", google_cse_id: str = GoogleSearch.DEFAULT_CSE_ID,
               timeout: int = 30, useragent="SpiderFoot") -> list:
    """Every provider, built from a module's options, in the order 'auto' prefers them."""
    return [
        SearXNG(sf, base_url=searxng_url, engines=searxng_engines, auth_header=searxng_auth_header,
                username=searxng_username, password=searxng_password, timeout=timeout, useragent=useragent),
        MojeekSearch(sf, api_key=mojeek_api_key, timeout=timeout, useragent=useragent),
        GoogleSearch(sf, api_key=google_api_key, cse_id=google_cse_id, timeout=timeout, useragent=useragent),
    ]


def pick(providers: list, method: str = "auto") -> Optional[SearchProvider]:
    """The provider to use: the one `method` names if it is configured, or for 'auto' (or anything
    unknown) the first that is configured and still available. None when there is none."""
    method = str(method or "auto").strip().lower()
    for p in providers:
        if p.name == method:
            return p if p.configured else None
    for p in providers:
        if p.configured and p.available:
            return p
    return None


def fallback(providers: list, method: str, failed) -> Optional[SearchProvider]:
    """The provider to move on to once those in `failed` refused SpiderFoot for good (a fatal response).

    Only 'auto' (or an unknown method, which means 'auto') falls back: the
    first provider not in `failed` that is configured and still available,
    in preference order. A method that names a provider gets None, as does
    'auto' when no other provider is left.
    """
    method = str(method or "auto").strip().lower()
    if method in PROVIDERS:
        return None
    for p in providers:
        if p.configured and p.available and not any(p is f for f in failed):
            return p
    return None


def choose(providers: list, method: str, module: str, google_option: str = "google_api_key") -> tuple:
    """pick() for a module, with the errors to report when the choice falls short.

    Args:
        providers (list): candidates(), in preference order
        method (str): the module's method option
        module (str): the module's name, for the messages
        google_option (str): the name of the module's Google key option

    Returns:
        tuple: (the provider or None, a list of error messages)
    """
    messages = [f"{p.label} is set up but cannot be used: {p.problem}." for p in providers if p.attempted and not p.configured]
    chosen = pick(providers, method)
    if chosen is not None:
        return chosen, messages

    method = str(method or "auto").strip().lower()
    named = next((p for p in providers if p.name == method), None)
    google = next((p for p in providers if isinstance(p, GoogleSearch)), None)
    if named is not None:
        if not named.attempted:
            messages.append(f"You enabled {module} with search method '{method}', but {named.problem}.")
    elif google is not None and google.configured and not google.available:
        messages.append(f"You enabled {module} with only a Google API key, but Google discontinued the Custom Search "
                        f"JSON API on {GoogleSearch.SUNSET.isoformat()}: set searxng_url or mojeek_api_key.")
    elif messages:
        messages.append(f"You enabled {module} and no other search provider is set up.")
    else:
        messages.append(f"You enabled {module} but set no search provider: set searxng_url (your own SearXNG "
                        f"instance), mojeek_api_key or {google_option} (Google, until {GoogleSearch.SUNSET.isoformat()}).")
    return None, messages
